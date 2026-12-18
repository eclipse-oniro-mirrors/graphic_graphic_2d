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

#include "gtest/gtest.h"

#include <atomic>
#include <limits>
#include <thread>

#include <parameters.h>
#include <iservice_registry.h>
#include <system_ability_definition.h>
#include "hdi_backend.h"
#include "mock_hdi_device.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "rs_render_service.h"
#if defined(RS_ENABLE_VK) && !defined(ROSEN_ARKUI_X)
#include "rs_frame_report.h"
#endif
#include "rs_render_process_manager.h"
#include "render_server/rs_render_multi_process_manager.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "vsync/vsync_manager.h"
#include "screen_manager/rs_screen_manager.h"
#include "screen_manager/rs_screen.h"
#include "rs_render_composer_manager.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "core/transaction/rs_client_to_render_connection.h"
#include "vsync/vsync_manager_agent.h"
#include "feature/hyper_graphic_manager/hgm_context.h"
#include "hgm_core.h"
#include "dfx/rs_service_dumper.h"
#include "dfx/rs_service_dump_manager.h"
#include "rs_game_frame_handler.h"
#include "graphic_feature_param_manager.h"
#include "vsync_distributor.h"
#include "hpae_base/rs_hpae_hianimation.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "platform/common/rs_system_properties.h"
#include "feature/color_picker/rs_color_picker_thread.h"
#include "common/rs_background_thread.h"
#include "common/rs_common_def.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr int32_t INVALID_FD = -1;
constexpr int32_t VALID_FD = 1;
constexpr ScreenId TEST_SCREEN_ID = 1;
constexpr NodeId TEST_NODE_ID = 100;
constexpr int32_t SLEEP_TIME = 5000;

constexpr int MAX_DEATH_RECIPIENT_SUCCESS_COUNT = std::numeric_limits<int>::max();
constexpr int FIRE_SERVICE_DEATH_ON_REGISTRATION_COUNT = 1;
// The second AddDeathRecipient call belongs to the render connection (service connection registers first).
constexpr int FIRE_RENDER_DEATH_ON_REGISTRATION_COUNT = 2;

RSRenderService::ConnectionEntry MakeTestConnectionEntry(const sptr<IRemoteObject>& tokenObj, pid_t remotePid)
{
    sptr<RSVsyncManagerAgent> vsyncAgent = new RSVsyncManagerAgent(nullptr, nullptr, nullptr);
    sptr<RSIClientToServiceConnection> serviceConn =
        new RSClientToServiceConnection(remotePid, nullptr, nullptr, nullptr, tokenObj, vsyncAgent);
    sptr<RSIClientToRenderConnection> renderConn = new RSClientToRenderConnection(remotePid, nullptr, tokenObj);
    return { serviceConn, renderConn, remotePid };
}

RSRenderService::ConnectionEntry AddExistingTestConnection(
    RSRenderService& renderService, const sptr<RSIConnectionToken>& token)
{
    pid_t remotePid = renderService.GetCallingPid();
    auto entry = MakeTestConnectionEntry(token->AsObject(), remotePid);
    renderService.connections_[token->AsObject()] = entry;
    renderService.pidConnectionCounts_[remotePid] = 1;
    return entry;
}

void CheckConnectionReuse(const sptr<RSRenderService>& renderService, const sptr<RSIConnectionToken>& token,
    const RSRenderService::ConnectionEntry& entry, int callCount, std::atomic<int>& mismatchCount)
{
    for (int i = 0; i < callCount; ++i) {
        auto result = renderService->CreateConnection(token);
        if (result.first.GetRefPtr() != entry.serviceConn.GetRefPtr() ||
            result.second.GetRefPtr() != entry.renderConn.GetRefPtr()) {
            mismatchCount.fetch_add(1);
        }
    }
}

/**
 * @brief Connection token whose death registration result, death state and remote object are test controlled.
 *
 * A plain IPC stub always rejects AddDeathRecipient, so the publication success path and the
 * already-dead token path of RSRenderService::CreateConnection need a controllable token.
 */
class RSRenderServiceTestToken : public OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken> {
public:
    explicit RSRenderServiceTestToken(int deathRecipientSuccessCount = MAX_DEATH_RECIPIENT_SUCCESS_COUNT,
        bool objectDead = false, bool validObject = true, int fireDeathOnCount = 0)
        : deathRecipientSuccessCount_(deathRecipientSuccessCount), objectDead_(objectDead),
          validObject_(validObject), fireDeathOnCount_(fireDeathOnCount)
    {}
    ~RSRenderServiceTestToken() noexcept override = default;

    bool AddDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        ++addDeathRecipientCount_;
        if (recipient != nullptr && fireDeathOnCount_ == addDeathRecipientCount_) {
            // Simulate IPC reporting the token death while the connection is still being published.
            recipient->OnRemoteDied(AsObject());
        }
        return addDeathRecipientCount_ <= deathRecipientSuccessCount_;
    }

    bool RemoveDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& recipient) override
    {
        (void)recipient;
        return true;
    }

    bool AddRefreshRecipient(const sptr<IRemoteObject::RefreshRecipient>& recipient) override
    {
        (void)recipient;
        ++addRefreshRecipientCount_;
        return true;
    }

    bool IsObjectDead() const override
    {
        return objectDead_;
    }

    sptr<IRemoteObject> AsObject() override
    {
        if (!validObject_) {
            return nullptr;
        }
        return OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>::AsObject();
    }

    int addDeathRecipientCount_ = 0;
    int addRefreshRecipientCount_ = 0;

private:
    int deathRecipientSuccessCount_ = 0;
    bool objectDead_ = false;
    bool validObject_ = true;
    int fireDeathOnCount_ = 0;
};

void InitNewConnectionTestEnv(const sptr<RSRenderService>& renderService)
{
    // CreateNewConnection needs a vsync manager and a render process manager to build live connections.
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->renderProcessManager_ = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
}
} // namespace

class RSRenderServiceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline sptr<RSScreenManager> screenManager_ = nullptr;
    static inline sptr<RSVsyncManager> vsyncManager_ = nullptr;
};

void RSRenderServiceTest::SetUpTestCase()
{
    OHOS::system::SetParameter("bootevent.samgr.ready", "false");
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
}

void RSRenderServiceTest::TearDownTestCase()
{
    if (RSSystemProperties::IsUseVulkan()) {
        auto& uniRenderEngine = RSUniRenderThread::Instance().uniRenderEngine_;
        if (uniRenderEngine != nullptr) {
            uniRenderEngine->skContext_ = nullptr;
        }
        uniRenderEngine.reset();
#if defined(RS_ENABLE_UNI_RENDER) && (defined(RS_ENABLE_GL) || defined(RS_ENABLE_VK))
        RSColorPickerThread::Instance().gpuContext_.reset();
        RSColorPickerThread::Instance().renderContext_.reset();
        RSBackgroundThread::Instance().gpuContext_.reset();
        RSBackgroundThread::Instance().renderContext_.reset();
#endif
    }
    HianimationManager::GetInstance().CloseDevice();
    screenManager_ = nullptr;
    vsyncManager_ = nullptr;
    // Reset static std::function in RsFrameReport before exit.
    // Empty std::function destructor is a no-op, avoiding SIGSEGV during atexit destruction.
    // See: cppcrash-RenderServiceTest SIGSEGV in ~function() during exit.
#if defined(RS_ENABLE_VK) && !defined(ROSEN_ARKUI_X)
    RsFrameReport::dlopenFunc = nullptr;
    RsFrameReport::dlsymFunc = nullptr;
#endif
}

void RSRenderServiceTest::SetUp() {}

void RSRenderServiceTest::TearDown()
{
    usleep(SLEEP_TIME);
    HianimationManager::GetInstance().CloseDevice();
}

HWTEST_F(RSRenderServiceTest, InitRenderServerConfig001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    renderService->InitRenderServerConfig();
    ASSERT_NE(renderService->renderModeConfig_, nullptr);
}

HWTEST_F(RSRenderServiceTest, InitCCMConfig001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    renderService->InitCCMConfig();
}

HWTEST_F(RSRenderServiceTest, CoreComponentsInit001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->InitRenderServerConfig();
    bool result = renderService->CoreComponentsInit();
    ASSERT_TRUE(result);
}

HWTEST_F(RSRenderServiceTest, FeatureComponentInit001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    renderService->renderModeConfig_ = RenderModeConfigBuilder().Build();
    renderService->FeatureComponentInit();
    ASSERT_NE(renderService->rsDumper_, nullptr);
    ASSERT_NE(renderService->rsDumpManager_, nullptr);
}

HWTEST_F(RSRenderServiceTest, RenderProcessManagerInit001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->InitRenderServerConfig();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    if (auto mgr = HgmCore::Instance().GetFrameRateMgr()) {
        auto func = [](bool forceUpdate, ScreenId activeScreenId) {};
        auto rsDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "rs");
        auto appDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "app");
        auto runner2 = AppExecFwk::EventRunner::Create(false);
        auto handler = std::make_shared<AppExecFwk::EventHandler>(runner2);
        renderService->hgmContext_ = std::make_shared<HgmContext>(
            handler, mgr, func, appDistributor, rsDistributor);
    }
    renderService->RenderProcessManagerInit();
    ASSERT_NE(renderService->renderProcessManager_, nullptr);
}

/**
 * @tc.name: RenderProcessManagerInit002
 * @tc.desc: Test RenderProcessManagerInit when all HDI registrations succeed, must return true
 * @tc.type: FUNC
 * @tc.require: issue#26808
 */
HWTEST_F(RSRenderServiceTest, RenderProcessManagerInit002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->InitRenderServerConfig();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    auto hdiDeviceMock = Mock::HdiDeviceMock::GetInstance();
    ASSERT_NE(hdiDeviceMock, nullptr);
    auto backend = HdiBackend::GetInstance();
    ASSERT_NE(backend, nullptr);
    auto origDevice = backend->device_;
    backend->device_ = hdiDeviceMock;
    EXPECT_CALL(*hdiDeviceMock, RegHotPlugCallback(_, _)).WillOnce(testing::Return(0));
    EXPECT_CALL(*hdiDeviceMock, RegRefreshCallback(_, _)).WillOnce(testing::Return(0));
    EXPECT_CALL(*hdiDeviceMock, RegHwcDeadCallback(_, _)).WillOnce(testing::Return(true));
    EXPECT_CALL(*hdiDeviceMock, RegHwcEventCallback(_, _)).WillOnce(testing::Return(0));
    EXPECT_CALL(*hdiDeviceMock, RegScreenVBlankIdleCallback(_, _)).WillOnce(testing::Return(0));
    EXPECT_TRUE(renderService->RenderProcessManagerInit());
    backend->device_ = origDevice;
}

HWTEST_F(RSRenderServiceTest, SAMgrRegister001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    bool result = renderService->SAMgrRegister();
    ASSERT_FALSE(result);
}

HWTEST_F(RSRenderServiceTest, SAMgrRegister002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    OHOS::system::SetParameter("bootevent.samgr.ready", "true");
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(samgr, nullptr);
    bool alreadyRegistered = samgr->CheckSystemAbility(RENDER_SERVICE) != nullptr;
    bool result = renderService->SAMgrRegister();
    // tolerate the tiny window where the real render_service finishes its own registration
    // between our CheckSystemAbility and AddSystemAbility calls
    bool registeredAfter = samgr->CheckSystemAbility(RENDER_SERVICE) != nullptr;
    if (result) {
        // registration succeeded: the ability must be visible now
        EXPECT_TRUE(registeredAfter);
    } else {
        // failure is acceptable only when the ability was already registered
        // (before or during the call); the bounded retries must not return false otherwise
        EXPECT_TRUE(alreadyRegistered || registeredAfter);
    }
}

HWTEST_F(RSRenderServiceTest, Run001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    renderService->Run();
}

HWTEST_F(RSRenderServiceTest, Run002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->runner_ = runner;
    std::thread renderThread([renderService]() { renderService->Run(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (renderService->runner_) {
        renderService->runner_->Stop();
    }
    renderThread.join();
}

HWTEST_F(RSRenderServiceTest, RegisterRenderProcessConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->renderProcessManager_ = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    auto result = renderService->RegisterRenderProcessConnection();
    ASSERT_EQ(result, nullptr);
}

HWTEST_F(RSRenderServiceTest, GetConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    ASSERT_NE(token, nullptr);
    auto result = renderService->GetConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
}

/**
 * @tc.name: GetConnection002
 * @tc.desc: Test GetConnection with a nullptr token, verify the nullptr early-return branch.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, GetConnection002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = nullptr;
    auto result = renderService->GetConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
}

HWTEST_F(RSRenderServiceTest, CreateConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = nullptr;
    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
}

HWTEST_F(RSRenderServiceTest, CreateConnectionExistingToken001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto entry = AddExistingTestConnection(*renderService, token);

    auto first = renderService->CreateConnection(token);
    auto second = renderService->CreateConnection(token, true);
    ASSERT_EQ(first.first.GetRefPtr(), entry.serviceConn.GetRefPtr());
    ASSERT_EQ(first.second.GetRefPtr(), entry.renderConn.GetRefPtr());
    ASSERT_EQ(second.first.GetRefPtr(), entry.serviceConn.GetRefPtr());
    ASSERT_EQ(second.second.GetRefPtr(), entry.renderConn.GetRefPtr());
    EXPECT_EQ(renderService->connections_.size(), 1);
    EXPECT_EQ(renderService->pidConnectionCounts_[entry.remotePid], 1);

    // needRefresh is creation-time state; reuse must not register another refresh recipient.
    auto serviceConn = static_cast<RSClientToServiceConnection*>(entry.serviceConn.GetRefPtr());
    auto renderConn = static_cast<RSClientToRenderConnection*>(entry.renderConn.GetRefPtr());
    EXPECT_EQ(serviceConn->connRefreshRecipient_, nullptr);
    EXPECT_EQ(renderConn->connRefreshRecipient_, nullptr);
}

HWTEST_F(RSRenderServiceTest, CreateConnectionExistingTokenAtLimit001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto entry = AddExistingTestConnection(*renderService, token);
    renderService->pidConnectionCounts_[entry.remotePid] = MAX_CONNECTION_COUNT_PER_PID;

    auto reused = renderService->CreateConnection(token);
    EXPECT_EQ(reused.first.GetRefPtr(), entry.serviceConn.GetRefPtr());
    EXPECT_EQ(reused.second.GetRefPtr(), entry.renderConn.GetRefPtr());

    sptr<RSIConnectionToken> newToken = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto rejected = renderService->CreateConnection(newToken);
    EXPECT_EQ(rejected.first, nullptr);
    EXPECT_EQ(rejected.second, nullptr);
    EXPECT_EQ(renderService->connections_.size(), 1);
    EXPECT_EQ(renderService->pidConnectionCounts_[entry.remotePid], MAX_CONNECTION_COUNT_PER_PID);
}

HWTEST_F(RSRenderServiceTest, CreateConnectionReuseRejectsDiscardedServiceConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto entry = AddExistingTestConnection(*renderService, token);
    auto serviceConn = static_cast<RSClientToServiceConnection*>(entry.serviceConn.GetRefPtr());
    serviceConn->MarkAsDiscarded();

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_EQ(renderService->connections_.size(), 1);
}

HWTEST_F(RSRenderServiceTest, CreateConnectionReuseRejectsDiscardedRenderConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto entry = AddExistingTestConnection(*renderService, token);
    auto renderConn = static_cast<RSClientToRenderConnection*>(entry.renderConn.GetRefPtr());
    renderConn->MarkAsDiscarded();

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_EQ(renderService->connections_.size(), 1);
}

HWTEST_F(RSRenderServiceTest, CreateConnectionRejectsDifferentPid001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    pid_t remotePid = renderService->GetCallingPid();
    auto entry = MakeTestConnectionEntry(token->AsObject(), remotePid + 1);
    renderService->connections_[token->AsObject()] = entry;

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    ASSERT_EQ(renderService->connections_.size(), 1);
    EXPECT_EQ(renderService->connections_[token->AsObject()].serviceConn.GetRefPtr(), entry.serviceConn.GetRefPtr());
}

HWTEST_F(RSRenderServiceTest, CreateConnectionConcurrentReuse001, TestSize.Level1)
{
    constexpr int threadCount = 8;
    constexpr int callCount = 32;
    auto renderService = sptr<RSRenderService>::MakeSptr();
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto entry = AddExistingTestConnection(*renderService, token);
    std::atomic<int> mismatchCount { 0 };
    std::vector<std::thread> workers;

    for (int i = 0; i < threadCount; ++i) {
        workers.emplace_back([renderService, token, &entry, callCount, &mismatchCount]() {
            CheckConnectionReuse(renderService, token, entry, callCount, mismatchCount);
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }
    EXPECT_EQ(mismatchCount.load(), 0);
    EXPECT_EQ(renderService->connections_.size(), 1);
    EXPECT_EQ(renderService->pidConnectionCounts_[entry.remotePid], 1);
}

/**
 * @tc.name: CreateConnectionNewConnection001
 * @tc.desc: Test a new connection pair is published with refresh recipients when needRefresh is true
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionNewConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken();

    auto result = renderService->CreateConnection(token, true);
    ASSERT_NE(result.first, nullptr);
    ASSERT_NE(result.second, nullptr);
    pid_t remotePid = renderService->GetCallingPid();
    EXPECT_EQ(renderService->connections_.size(), 1);
    EXPECT_EQ(renderService->pidConnectionCounts_[remotePid], 1);

    auto serviceConn = static_cast<RSClientToServiceConnection*>(result.first.GetRefPtr());
    auto renderConn = static_cast<RSClientToRenderConnection*>(result.second.GetRefPtr());
    EXPECT_TRUE(serviceConn->needRefresh_);
    EXPECT_NE(serviceConn->connRefreshRecipient_, nullptr);
    EXPECT_NE(renderConn->connRefreshRecipient_, nullptr);
    EXPECT_TRUE(serviceConn->isPublished_);
    EXPECT_TRUE(renderConn->isPublished_);
    EXPECT_EQ(token->addRefreshRecipientCount_, 2);
}

/**
 * @tc.name: CreateConnectionNewConnectionWithoutRefresh001
 * @tc.desc: Test a new connection pair is published without refresh recipients when needRefresh is false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionNewConnectionWithoutRefresh001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken();

    auto result = renderService->CreateConnection(token, false);
    ASSERT_NE(result.first, nullptr);
    ASSERT_NE(result.second, nullptr);
    auto serviceConn = static_cast<RSClientToServiceConnection*>(result.first.GetRefPtr());
    auto renderConn = static_cast<RSClientToRenderConnection*>(result.second.GetRefPtr());
    EXPECT_FALSE(serviceConn->needRefresh_);
    EXPECT_EQ(serviceConn->connRefreshRecipient_, nullptr);
    EXPECT_EQ(renderConn->connRefreshRecipient_, nullptr);
    EXPECT_EQ(token->addRefreshRecipientCount_, 0);
}

/**
 * @tc.name: CreateConnectionServiceDeathRecipientFailure001
 * @tc.desc: Test a failed service connection death registration discards the pair before publication
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionServiceDeathRecipientFailure001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    // Both registrations are attempted even when the first one fails; the half-built pair is discarded after that.
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(0);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(renderService->pidConnectionCounts_.find(renderService->GetCallingPid()),
        renderService->pidConnectionCounts_.end());
    EXPECT_EQ(token->addDeathRecipientCount_, 2);
}

/**
 * @tc.name: CreateConnectionRenderDeathRecipientFailure001
 * @tc.desc: Test a failed render connection death registration discards the pair before publication
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionRenderDeathRecipientFailure001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    // The first registration succeeds, the second one fails: a half-registered pair must not be published.
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(1);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(token->addDeathRecipientCount_, 2);
}

/**
 * @tc.name: CreateConnectionNullTokenObject001
 * @tc.desc: Test an empty token remote object is rejected without touching the connection table
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionNullTokenObject001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(
        MAX_DEATH_RECIPIENT_SUCCESS_COUNT, false, false);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(token->addDeathRecipientCount_, 0);
}

/**
 * @tc.name: CreateConnectionDiscardedBeforeActivate001
 * @tc.desc: Test a render connection cleaned during registration is not published, Activate refuses it
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionDiscardedBeforeActivate001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    // The token reports its death while the render connection is being registered; the cleanup is immediate
    // because the delayed resource handler created by the production code starts disabled.
    // Activate() then refuses the connection, so the pair is dropped before publication.
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(
        MAX_DEATH_RECIPIENT_SUCCESS_COUNT, false, true, FIRE_RENDER_DEATH_ON_REGISTRATION_COUNT);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(renderService->pidConnectionCounts_.find(renderService->GetCallingPid()),
        renderService->pidConnectionCounts_.end());
    EXPECT_EQ(token->addDeathRecipientCount_, 2);
}

/**
 * @tc.name: CreateConnectionDiscardedServiceBeforePublication001
 * @tc.desc: Test service cleanup during registration prevents publication of the whole pair
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionDiscardedServiceBeforePublication001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(
        MAX_DEATH_RECIPIENT_SUCCESS_COUNT, false, true, FIRE_SERVICE_DEATH_ON_REGISTRATION_COUNT);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(renderService->pidConnectionCounts_.find(renderService->GetCallingPid()),
        renderService->pidConnectionCounts_.end());
    EXPECT_EQ(token->addDeathRecipientCount_, 2);
}

/**
 * @tc.name: CreateConnectionDeadToken001
 * @tc.desc: Test a token that died during construction is never published
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, CreateConnectionDeadToken001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    InitNewConnectionTestEnv(renderService);
    // IPC marks a proxy dead before OnRemoteDied, so a dead token must never be published.
    sptr<RSRenderServiceTestToken> token = new RSRenderServiceTestToken(
        MAX_DEATH_RECIPIENT_SUCCESS_COUNT, true);

    auto result = renderService->CreateConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    EXPECT_TRUE(renderService->connections_.empty());
    EXPECT_EQ(renderService->pidConnectionCounts_.find(renderService->GetCallingPid()),
        renderService->pidConnectionCounts_.end());
}

HWTEST_F(RSRenderServiceTest, RemoveConnection001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = nullptr;
    bool result = renderService->RemoveConnection(token);
    ASSERT_FALSE(result);
}

HWTEST_F(RSRenderServiceTest, RemoveConnection002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    bool result = renderService->RemoveConnection(token);
    ASSERT_FALSE(result);
}

HWTEST_F(RSRenderServiceTest, Dump001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    renderService->rsDumper_ = std::make_shared<RSServiceDumper>(
        renderService->handler_, renderService->screenManager_, renderService->rsRenderComposerManager_);
    renderService->rsDumpManager_ = std::make_shared<RSServiceDumpManager>();
    renderService->rsDumper_->RsDumpInit(renderService->rsDumpManager_);
    std::vector<std::u16string> args;
    int fd = INVALID_FD;
    int result = renderService->Dump(fd, args);
    EXPECT_NE(result, OHOS::NO_ERROR);
}

HWTEST_F(RSRenderServiceTest, Dump002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    renderService->rsDumper_ = std::make_shared<RSServiceDumper>(
        renderService->handler_, renderService->screenManager_, renderService->rsRenderComposerManager_);
    renderService->rsDumpManager_ = std::make_shared<RSServiceDumpManager>();
    renderService->rsDumper_->RsDumpInit(renderService->rsDumpManager_);
    std::vector<std::u16string> args;
    int fd = VALID_FD;
    int result = renderService->Dump(fd, args);
    EXPECT_EQ(result, OHOS::NO_ERROR);
}

HWTEST_F(RSRenderServiceTest, GetRefreshInfoToSP001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    std::string dumpString;
    renderService->GetRefreshInfoToSP(dumpString, TEST_NODE_ID);
}

HWTEST_F(RSRenderServiceTest, FpsDump001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    std::string dumpString;
    std::string arg = "fps";
    renderService->FpsDump(dumpString, arg);
}

HWTEST_F(RSRenderServiceTest, HandlePowerStatus001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    ScreenPowerStatus status = ScreenPowerStatus::POWER_STATUS_OFF;
    renderService->HandlePowerStatus(TEST_SCREEN_ID, status);
}

HWTEST_F(RSRenderServiceTest, GetProcessInfo001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    sptr<IRemoteObject> vsyncToken = nullptr;
    auto result = renderService->GetProcessInfo(TEST_SCREEN_ID, vsyncToken);
    EXPECT_EQ(result.first, nullptr);
}

HWTEST_F(RSRenderServiceTest, InitGameFrameHandler001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->InitGameFrameHandler();
    ASSERT_NE(renderService->rsGameFrameHandler_, nullptr);
}

HWTEST_F(RSRenderServiceTest, GetGameFrameHandler001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->InitGameFrameHandler();
    auto& handler = renderService->GetGameFrameHandler();
    ASSERT_NE(handler, nullptr);
}

HWTEST_F(RSRenderServiceTest, GetGameFrameHandler002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    renderService->rsGameFrameHandler_ = nullptr;
    auto& handler = renderService->GetGameFrameHandler();
    ASSERT_EQ(handler, nullptr);
}

HWTEST_F(RSRenderServiceTest, GetHgmContext001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto context = renderService->GetHgmContext();
    EXPECT_EQ(context, nullptr);
}

HWTEST_F(RSRenderServiceTest, HandlePowerStatus002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    ScreenPowerStatus status = ScreenPowerStatus::POWER_STATUS_ON;
    renderService->HandlePowerStatus(TEST_SCREEN_ID, status);
}

HWTEST_F(RSRenderServiceTest, HandlePowerStatus003, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    ScreenPowerStatus status = ScreenPowerStatus::POWER_STATUS_OFF_FAKE;
    renderService->HandlePowerStatus(TEST_SCREEN_ID, status);
}

HWTEST_F(RSRenderServiceTest, OnProcessDisconnected001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);
    renderService->hgmContext_ = nullptr;

    auto originalUniRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;

    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    renderService->rsRenderComposerManager_->OnScreenConnected(output, property);

    RSRenderService::ScreenManagerListener listener(*renderService);
    listener.OnProcessDisconnected(TEST_SCREEN_ID);

    RSUniRenderJudgement::uniRenderEnabledType_ = originalUniRenderType;
}

HWTEST_F(RSRenderServiceTest, OnProcessDisconnected002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    renderService->vsyncManager_ = sptr<RSVsyncManager>::MakeSptr();
    renderService->vsyncManager_->init(renderService->screenManager_);
    renderService->rsRenderComposerManager_ = std::make_shared<RSRenderComposerManager>(renderService->handler_);

    auto func = [](bool forceUpdate, ScreenId activeScreenId) {};
    auto rsDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "rs");
    auto appDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "app");
    auto runner2 = AppExecFwk::EventRunner::Create(false);
    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner2);
    auto frameRateMgr = std::make_shared<HgmFrameRateManager>();
    renderService->hgmContext_ =
        std::make_shared<HgmContext>(handler, frameRateMgr, func, appDistributor, rsDistributor);

    auto originalUniRenderType = RSUniRenderJudgement::uniRenderEnabledType_;
    RSUniRenderJudgement::uniRenderEnabledType_ = UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL;

    auto output = std::make_shared<HdiOutput>(TEST_SCREEN_ID);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    renderService->rsRenderComposerManager_->OnScreenConnected(output, property);

    RSRenderService::ScreenManagerListener listener(*renderService);
    listener.OnProcessDisconnected(TEST_SCREEN_ID);

    RSUniRenderJudgement::uniRenderEnabledType_ = originalUniRenderType;
}
/**
 * @tc.name: RegisterRenderProcessConnection002
 * @tc.desc: Test RegisterRenderProcessConnection returns nullptr when pid is not valid (false branch)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, RegisterRenderProcessConnection002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    auto multiProcessManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    renderService->renderProcessManager_ = multiProcessManager;
    // processToScreenOutputMap_ is empty, IsValidRenderProcessPid returns false for any pid
    auto result = renderService->RegisterRenderProcessConnection();
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: RegisterRenderProcessConnection003
 * @tc.desc: Test RegisterRenderProcessConnection returns non-null when pid is valid (true branch)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, RegisterRenderProcessConnection003, TestSize.Level2)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(false);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    auto multiProcessManager = sptr<RSMultiRenderProcessManager>::MakeSptr(*renderService);
    renderService->renderProcessManager_ = multiProcessManager;
    pid_t childPid = fork();
    ASSERT_GE(childPid, 0);
    if (childPid == 0) {
        pause();
        _exit(0);
    }
    ProcessUniqueId childUid{childPid};
    multiProcessManager->stateStore_.AddScreenOutputToProcess(childUid, TEST_SCREEN_ID, nullptr);
    auto result = multiProcessManager->CreateRenderToServiceConnection(childPid);
    EXPECT_NE(result, nullptr);
    // Cleanup
    multiProcessManager->stateStore_.RemoveScreenOutputFromProcess(childUid, TEST_SCREEN_ID);
    kill(childPid, SIGKILL);
    int status = 0;
    waitpid(childPid, &status, 0);
}

/**
 * @tc.name: GetConnectionTest001
 * @tc.desc: branch 1 - token is nullptr, returns {nullptr, nullptr}
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceTest, GetConnectionTest001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = nullptr;
    auto result = renderService->GetConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
}

/**
 * @tc.name: GetConnectionTest002
 * @tc.desc: branch 2 - token non-null but not found in connections_, returns {nullptr, nullptr}
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceTest, GetConnectionTest002, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    ASSERT_NE(token, nullptr);
    auto result = renderService->GetConnection(token);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
}

/**
 * @tc.name: GetConnectionTest003
 * @tc.desc: branch 3 - token found in connections_, returns the stored pair
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceTest, GetConnectionTest003, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    sptr<RSIConnectionToken> token = new OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>();
    auto tokenObj = token->AsObject();
    sptr<RSVsyncManagerAgent> vsyncAgent = new RSVsyncManagerAgent(nullptr, nullptr, nullptr);
    sptr<RSIClientToServiceConnection> serviceConn =
        new RSClientToServiceConnection(0, nullptr, nullptr, nullptr, tokenObj, vsyncAgent);
    sptr<RSIClientToRenderConnection> renderConn =
        new RSClientToRenderConnection(0, nullptr, tokenObj);
    renderService->connections_[tokenObj] = {serviceConn, renderConn};
    auto result = renderService->GetConnection(token);
    ASSERT_EQ(result.first.GetRefPtr(), serviceConn.GetRefPtr());
    ASSERT_EQ(result.second.GetRefPtr(), renderConn.GetRefPtr());
}

#ifdef RES_SCHED_ENABLE
/**
 * @tc.name: SubScribeSystemAbility001
 * @tc.desc: Test RSRenderService::SubScribeSystemAbility
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderServiceTest, SubScribeSystemAbilityTest001, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    ASSERT_EQ(renderService->saStatusChangeListener_, nullptr);
    renderService->SubScribeSystemAbility();
    EXPECT_NE(renderService->saStatusChangeListener_, nullptr);
}
#endif
} // namespace OHOS::Rosen
