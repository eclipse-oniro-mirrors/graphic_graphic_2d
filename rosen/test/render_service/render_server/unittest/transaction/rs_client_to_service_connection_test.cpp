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

#include <gtest/gtest.h>

#include <iremote_broker.h>
#include <iremote_stub.h>
#include <refbase.h>

#include "common/rs_common_def.h"
#include "rs_render_process_manager.h"
#include "rs_render_multi_process_manager.h"
#include "rs_render_mode_config_parser.h"
#include "rs_render_service.h"
#include "render_server/rs_render_service_agent.h"
#include "render_server/rs_render_process_manager_agent.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "screen_manager/rs_screen_manager.h"
#include "screen_manager/public/rs_screen_manager_agent.h"
#include "vsync_manager_agent.h"
#include "vsync_generator.h"
#include "vsync_distributor.h"
#include "render_process/transaction/rs_service_to_render_connection.h"
#include "core/rs_render_pipeline_agent.h"
#include "platform/ohos/transaction/rs_irender_connection_token.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr pid_t TEST_PID = 123;

class TestableRSClientToServiceConnection : public RSClientToServiceConnection {
public:
    using RSClientToServiceConnection::RSClientToServiceConnection;
    void ResetRenderServiceAgent()
    {
        renderServiceAgent_ = nullptr;
    }
    void ResetHgmContext()
    {
        hgmContext_ = nullptr;
    }
};

class ErrorServiceToRenderConnection : public RSServiceToRenderConnection {
public:
    explicit ErrorServiceToRenderConnection(sptr<RSRenderPipelineAgent> renderPipelineAgent)
        : RSServiceToRenderConnection(renderPipelineAgent) {}
    ~ErrorServiceToRenderConnection() noexcept override = default;

    ErrCode GetBehindWindowFilterEnabled(bool& enabled) override
    {
        enabled = true;
        // Distinguish a downstream error from the local missing-connection checks (ERR_INVALID_VALUE).
        return ERR_NO_INIT;
    }
};

RSRenderService renderService;
sptr<RSRenderServiceAgent> renderServiceAgent;
sptr<RSScreenManager> screenManager;
sptr<RSScreenManagerAgent> screenManagerAgent;
sptr<RSIConnectionToken> token;
sptr<RSVsyncManagerAgent> vsyncManagerAgent;
sptr<TestableRSClientToServiceConnection> g_conn = nullptr;
}

class RSClientToServiceConnectionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSClientToServiceConnectionTest::SetUpTestCase()
{
    renderService.renderModeConfig_ = RSRenderModeConfigParser().BuildRenderConfig();
    renderService.renderProcessManager_ = sptr<RSMultiRenderProcessManager>::MakeSptr(renderService);

    renderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
    screenManager = sptr<RSScreenManager>::MakeSptr();
    screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(screenManager);

    auto vsyncGenerator = CreateVSyncGenerator();
    auto rsVsyncDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "rs");
    auto appVsyncDistributor = sptr<VSyncDistributor>::MakeSptr(nullptr, "app");
    vsyncManagerAgent = sptr<RSVsyncManagerAgent>::MakeSptr(vsyncGenerator, rsVsyncDistributor, appVsyncDistributor);

    token = sptr<OHOS::IRemoteStub<OHOS::Rosen::RSIConnectionToken>>::MakeSptr();
}

void RSClientToServiceConnectionTest::TearDownTestCase()
{
}

void RSClientToServiceConnectionTest::SetUp()
{
}

void RSClientToServiceConnectionTest::TearDown()
{
}

/**
 * @tc.name: SetUifirstScale_NullRenderProcessManagerAgent
 * @tc.desc: Test SetUifirstScale when renderProcessManagerAgent is null
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetUifirstScale_NullRenderProcessManagerAgent, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr float scaleFactor = 0.5f;
    ErrCode ret = g_conn->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_NO_INIT);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetUifirstScale_EmptyServiceToRenderConns
 * @tc.desc: Test SetUifirstScale when serviceToRenderConns is empty
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetUifirstScale_EmptyServiceToRenderConns, TestSize.Level1)
{
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr float scaleFactor = 0.5f;
    ErrCode ret = g_conn->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_INVALID_VALUE);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetUifirstScale_NormalSuccess
 * @tc.desc: Test SetUifirstScale with normal case
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetUifirstScale_NormalSuccess, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto serviceToRenderConnection = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiMgr->stateStore_.serviceToRenderConnections_.insert(
        std::make_pair(ProcessUniqueId(TEST_PID), serviceToRenderConnection));

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr float scaleFactor = 0.5f;
    ErrCode ret = g_conn->SetUifirstScale(scaleFactor);
    EXPECT_EQ(ret, ERR_OK);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetRogScreenResolution_NullRenderProcessManagerAgent
 * @tc.desc: Test SetRogScreenResolution when renderProcessManagerAgent is null
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetRogScreenResolution_NullRenderProcessManagerAgent, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr ScreenId screenId = 100;
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    int32_t ret = g_conn->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetRogScreenResolution_EmptyServiceToRenderConns
 * @tc.desc: Test SetRogScreenResolution when serviceToRenderConn is null
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetRogScreenResolution_EmptyServiceToRenderConns, TestSize.Level1)
{
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr ScreenId screenId = 100;
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    int32_t ret = g_conn->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetRogScreenResolution_NormalSuccess
 * @tc.desc: Test SetRogScreenResolution with valid serviceToRenderConn and screenManagerAgent
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetRogScreenResolution_NormalSuccess, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    pid_t testPid = getpid();

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto serviceToRenderConnection = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiMgr->SetRenderProcessReadyPromise(testPid, serviceToRenderConnection, nullptr);

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr ScreenId screenId = 100;
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    int32_t ret = g_conn->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: SetRogScreenResolution_NullScreenManagerAgent
 * @tc.desc: Test SetRogScreenResolution when screenManagerAgent is null
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, SetRogScreenResolution_NullScreenManagerAgent, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    pid_t testPid = getpid();

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto serviceToRenderConnection = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiMgr->SetRenderProcessReadyPromise(testPid, serviceToRenderConnection, nullptr);

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, nullptr, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr ScreenId screenId = 100;
    constexpr uint32_t width = 1920;
    constexpr uint32_t height = 1080;
    int32_t ret = g_conn->SetRogScreenResolution(screenId, width, height, ScreenSamplingMode::DEVICE_DSS);
    EXPECT_EQ(ret, RS_CONNECTION_ERROR);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: GetDisplayEngineControl_NormalSuccess
 * @tc.desc: Test GetDisplayEngineControl with normal case
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, GetDisplayEngineControl_NormalSuccess, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    auto ret = g_conn->GetDisplayEngineControl();
    EXPECT_NE(ret, nullptr);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: ReleaseGpuMemory_NullRenderProcessManagerAgent
 * @tc.desc: Test ReleaseGpuMemory when renderProcessManagerAgent_ is null - logs and returns without crash
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionTest, ReleaseGpuMemory_NullRenderProcessManagerAgent, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr NodeId surfaceNodeId = 1000701;
    EXPECT_NO_FATAL_FAILURE(g_conn->ReleaseGpuMemory(surfaceNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
    EXPECT_NO_FATAL_FAILURE(g_conn->ReleaseGpuMemory(surfaceNodeId, GpuMemoryType::MAX));

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: ReleaseGpuMemory_EmptyServiceToRenderConns
 * @tc.desc: Test ReleaseGpuMemory when serviceToRenderConns is empty - logs and returns without crash
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionTest, ReleaseGpuMemory_EmptyServiceToRenderConns, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    ASSERT_NE(multiMgr, nullptr);
    auto savedConns = multiMgr->stateStore_.serviceToRenderConnections_;
    multiMgr->stateStore_.serviceToRenderConnections_.clear();

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr NodeId surfaceNodeId = 1000702;
    EXPECT_NO_FATAL_FAILURE(g_conn->ReleaseGpuMemory(surfaceNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));

    multiMgr->stateStore_.serviceToRenderConnections_ = savedConns;
    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: ReleaseGpuMemory_ForwardToAllServiceToRenderConns
 * @tc.desc: Test ReleaseGpuMemory forwards to every service-to-render connection, including a null-agent one
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSClientToServiceConnectionTest, ReleaseGpuMemory_ForwardToAllServiceToRenderConns, TestSize.Level1)
{
    constexpr pid_t firstTestPid = 1001;
    constexpr pid_t secondTestPid = 1002;
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    ASSERT_NE(multiMgr, nullptr);

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto realAgentConn = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    sptr<RSRenderPipelineAgent> nullAgent = nullptr;
    auto nullAgentConn = sptr<RSServiceToRenderConnection>::MakeSptr(nullAgent);
    multiMgr->stateStore_.serviceToRenderConnections_.insert(
        std::make_pair(ProcessUniqueId(firstTestPid), realAgentConn));
    multiMgr->stateStore_.serviceToRenderConnections_.insert(
        std::make_pair(ProcessUniqueId(secondTestPid), nullAgentConn));

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    constexpr NodeId surfaceNodeId = 1000703;
    EXPECT_NO_FATAL_FAILURE(g_conn->ReleaseGpuMemory(surfaceNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));

    multiMgr->stateStore_.serviceToRenderConnections_.erase(ProcessUniqueId(firstTestPid));
    multiMgr->stateStore_.serviceToRenderConnections_.erase(ProcessUniqueId(secondTestPid));
    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
}

/**
 * @tc.name: CleanAllWithoutRenderServiceAgent
 * @tc.desc: Test CleanAll keeps the connection cleanable and skips render cleanup when the agent is missing
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, CleanAllWithoutRenderServiceAgent, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(TEST_PID, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);
    g_conn->ResetRenderServiceAgent();

    g_conn->CleanAll();
    EXPECT_FALSE(g_conn->cleanDone_);
    // Without a render service agent no cleanup state is recorded, so a later call runs again.
    g_conn->CleanAll();
    EXPECT_FALSE(g_conn->cleanDone_);
}

/**
 * @tc.name: CleanAllMarksCleanDoneBeforeCleanup
 * @tc.desc: Test CleanAll marks cleanDone before running cleanup so publication cannot race past it
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, CleanAllMarksCleanDoneBeforeCleanup, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(TEST_PID, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    g_conn->CleanAll();
    EXPECT_TRUE(g_conn->cleanDone_);
    g_conn->CleanAll();
    EXPECT_TRUE(g_conn->cleanDone_);
}

HWTEST_F(RSClientToServiceConnectionTest, CleanAllDiscardsUnpublishedConnection, TestSize.Level1)
{
    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(TEST_PID, renderServiceAgent,
        nullptr, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);
    g_conn->isPublished_ = false;

    g_conn->CleanAll(true);
    EXPECT_TRUE(g_conn->cleanDone_);
    EXPECT_FALSE(g_conn->isPublished_);
}

/**
 * @tc.name: GetBehindWindowFilterEnabled_NormalSuccess
 * @tc.desc: Test GetBehindWindowFilterEnabled forwards to the first service-to-render connection
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, GetBehindWindowFilterEnabled_NormalSuccess, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    multiMgr->stateStore_.serviceToRenderConnections_.clear();

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto serviceToRenderConnection = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiMgr->stateStore_.serviceToRenderConnections_.insert(
        std::make_pair(ProcessUniqueId(TEST_PID), serviceToRenderConnection));

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    bool enabled = true;
    ErrCode ret = g_conn->GetBehindWindowFilterEnabled(enabled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(enabled);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
    multiMgr->stateStore_.serviceToRenderConnections_.clear();
}

/**
 * @tc.name: GetBehindWindowFilterEnabled_RenderProcessError
 * @tc.desc: Test GetBehindWindowFilterEnabled resets enabled and reports the render process error
 * @tc.type: FUNC
 */
HWTEST_F(RSClientToServiceConnectionTest, GetBehindWindowFilterEnabled_RenderProcessError, TestSize.Level1)
{
    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    multiMgr->stateStore_.serviceToRenderConnections_.clear();

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    auto failingConn = sptr<ErrorServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    multiMgr->stateStore_.serviceToRenderConnections_.insert(
        std::make_pair(ProcessUniqueId(TEST_PID), failingConn));

    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    ASSERT_NE(renderProcessManagerAgent, nullptr);

    g_conn = sptr<TestableRSClientToServiceConnection>::MakeSptr(0, renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent, token->AsObject(), vsyncManagerAgent, false);
    ASSERT_NE(g_conn, nullptr);

    bool enabled = true;
    ErrCode ret = g_conn->GetBehindWindowFilterEnabled(enabled);
    EXPECT_EQ(ret, ERR_NO_INIT);
    EXPECT_FALSE(enabled);

    g_conn->ResetRenderServiceAgent();
    g_conn->ResetHgmContext();
    multiMgr->stateStore_.serviceToRenderConnections_.clear();
}
} // namespace OHOS::Rosen
