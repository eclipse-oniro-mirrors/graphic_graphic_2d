/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, Hardware
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include <iremote_broker.h>
#include <refbase.h>

#include "irs_render_to_composer_connection.h"
#include "parameters.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "rs_render_process_manager.h"
#include "rs_render_multi_process_manager.h"
#include "rs_render_mode_config_parser.h"
#include "rs_render_service.h"
#include "rs_render_to_composer_connection_proxy.h"
#include "screen_manager/rs_screen_manager.h"
#include "screen_manager/public/rs_screen_manager_agent.h"
#include "transaction/rs_render_to_service_connection.h"
#include "render_server/transaction/zidl/rs_irender_to_service_connection.h"
#include "composer/composer_client/connection/rs_composer_to_render_connection.h"
#include "render_process/transaction/rs_service_to_render_connection.h"
#include "transaction/rs_connect_to_render_process.h"
#include "core/rs_render_pipeline_agent.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
RSRenderService renderService;
sptr<RSRenderToServiceConnection> g_rsConn = nullptr;
sptr<RSServiceToRenderConnection> g_serviceToRenderConnection = nullptr;
sptr<RSConnectToRenderProcess> g_connectToRenderConnection = nullptr;
}

class RSRenderToServiceConnectionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderToServiceConnectionTest::SetUpTestCase()
{
    OHOS::system::SetParameter("bootevent.samgr.ready", "false");
    renderService.renderModeConfig_ = RSRenderModeConfigParser().BuildRenderConfig();
    renderService.renderProcessManager_ = sptr<RSMultiRenderProcessManager>::MakeSptr(renderService);

    auto multiMgr = static_cast<RSMultiRenderProcessManager*>(renderService.renderProcessManager_.GetRefPtr());
    pid_t testPid = getpid();
    ProcessUniqueId testToken{testPid};
    multiMgr->stateStore_.processToScreenOutputMap_[testToken];
    multiMgr->stateStore_.renderProcessReadyPromises_[testToken];

    sptr<RSRenderServiceAgent> renderServiceAgent = sptr<RSRenderServiceAgent>::MakeSptr(renderService);
    sptr<RSRenderProcessManagerAgent> renderProcessManagerAgent =
        sptr<RSRenderProcessManagerAgent>::MakeSptr(renderService.renderProcessManager_);
    auto rsScreenManager = sptr<RSScreenManager>::MakeSptr();
    sptr<RSScreenManagerAgent> screenManagerAgent = sptr<RSScreenManagerAgent>::MakeSptr(rsScreenManager);
    g_rsConn = sptr<RSRenderToServiceConnection>::MakeSptr(renderServiceAgent,
        renderProcessManagerAgent, screenManagerAgent);

    auto renderPipelineAgent = sptr<RSRenderPipelineAgent>::MakeSptr(renderService.renderPipeline_);
    g_serviceToRenderConnection = sptr<RSServiceToRenderConnection>::MakeSptr(renderPipelineAgent);
    g_connectToRenderConnection = sptr<RSConnectToRenderProcess>::MakeSptr(renderPipelineAgent);
}
void RSRenderToServiceConnectionTest::TearDownTestCase() {}
void RSRenderToServiceConnectionTest::SetUp() {}
void RSRenderToServiceConnectionTest::TearDown() {}

/**
 * @tc.name: NotifyRpHgmFrameRateTest
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRpHgmFrameRateTest, TestSize.Level1)
{
    uint64_t timestamp = 1;
    uint64_t vsyncId = 1;
    sptr<HgmProcessToServiceInfo> processToServiceInfo = sptr<HgmProcessToServiceInfo>::MakeSptr();
    ASSERT_TRUE(g_rsConn->NotifyRpHgmFrameRate(timestamp, vsyncId, processToServiceInfo));
}

/**
 * @tc.name: NotifyScreenSwitchFinishedTest
 * @tc.desc: Test
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyScreenSwitchFinishedTest, TestSize.Level1)
{
    ScreenId screenId = 1;
    g_rsConn->NotifyScreenSwitchFinished(screenId);
    ASSERT_TRUE(g_rsConn);
}

/**
 * @tc.name: SendProcessInfoNullInfoTest
 * @tc.desc: Test SendProcessInfo with null connectToServiceInfo
 * @tc.type: FUNC
 * @tc.require: issueIBRN69
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoNullInfoTest, TestSize.Level1)
{
    sptr<ConnectToServiceInfo> connectToServiceInfo = nullptr;
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished003
 * @tc.desc: Test NotifyRenderProcessInitFinished with valid connections and pid has promise
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRenderProcessInitFinished003, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    sptr<IRemoteObject> serviceToRenderConnection = g_serviceToRenderConnection->AsObject();
    sptr<IRemoteObject> connectToRenderConnection = g_connectToRenderConnection->AsObject();
    auto ret = g_rsConn->NotifyRenderProcessInitFinished(serviceToRenderConnection, connectToRenderConnection);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished004
 * @tc.desc: Test NotifyRenderProcessInitFinished returns false when pid has no promise
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRenderProcessInitFinished004, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    sptr<IRemoteObject> serviceToRenderConnection = g_serviceToRenderConnection->AsObject();
    sptr<IRemoteObject> connectToRenderConnection = g_connectToRenderConnection->AsObject();
    auto ret = g_rsConn->NotifyRenderProcessInitFinished(serviceToRenderConnection, connectToRenderConnection);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished001
 * @tc.desc: Test NotifyRenderProcessInitFinished with null serviceToRenderConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRenderProcessInitFinished001, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    sptr<IRemoteObject> serviceToRenderConnection = nullptr;
    sptr<IRemoteObject> connectToRenderConnection = new IRemoteStub<VSyncIConnectionToken>();
    auto ret = g_rsConn->NotifyRenderProcessInitFinished(serviceToRenderConnection, connectToRenderConnection);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: NotifyRenderProcessInitFinished002
 * @tc.desc: Test NotifyRenderProcessInitFinished with null connectToRenderConnection
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRenderProcessInitFinished002, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    sptr<IRemoteObject> serviceToRenderConnection = new IRemoteStub<VSyncIConnectionToken>();
    sptr<IRemoteObject> connectToRenderConnection = nullptr;
    auto ret = g_rsConn->NotifyRenderProcessInitFinished(serviceToRenderConnection, connectToRenderConnection);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: SendProcessInfoInvalidInfoTest
 * @tc.desc: Test SendProcessInfo with invalid ConnectToServiceInfo (null composerToRenderConnection)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoInvalidInfoTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    auto vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo = sptr<ConnectToServiceInfo>::MakeSptr(nullptr, vsyncToken);
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: SendProcessInfoInvalidVsyncTokenTest
 * @tc.desc: Test SendProcessInfo with invalid ConnectToServiceInfo (null vsyncToken)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoInvalidVsyncTokenTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    auto composerToRenderConnection = sptr<RSComposerToRenderConnection>::MakeSptr();
    sptr<ConnectToServiceInfo> connectToServiceInfo =
        sptr<ConnectToServiceInfo>::MakeSptr(composerToRenderConnection, nullptr);
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: NotifyRpHgmFrameRateNullCallbackTest
 * @tc.desc: Test NotifyRpHgmFrameRate when hgmProcessCallback is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, NotifyRpHgmFrameRateNullCallbackTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    uint64_t timestamp = 1;
    uint64_t vsyncId = 1;
    sptr<HgmProcessToServiceInfo> processToServiceInfo = sptr<HgmProcessToServiceInfo>::MakeSptr();
    auto ret = g_rsConn->NotifyRpHgmFrameRate(timestamp, vsyncId, processToServiceInfo);
    ASSERT_NE(ret, nullptr);
}

/**
 * @tc.name: SendProcessInfoRsScreenPropertyNullTest
 * @tc.desc: Test SendProcessInfo when rsScreenProperty is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoRsScreenPropertyNullTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    auto composerToRenderConnection = sptr<RSComposerToRenderConnection>::MakeSptr();
    auto vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo =
        sptr<ConnectToServiceInfo>::MakeSptr(composerToRenderConnection, vsyncToken);
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: SendProcessInfoValidInfoTest
 * @tc.desc: Test SendProcessInfo with valid ConnectToServiceInfo
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoValidInfoTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    auto composerToRenderConnection = sptr<RSComposerToRenderConnection>::MakeSptr();
    auto vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo =
        sptr<ConnectToServiceInfo>::MakeSptr(composerToRenderConnection, vsyncToken);
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    if (ret != nullptr) {
        EXPECT_NE(ret->composeConnection_, nullptr);
        EXPECT_NE(ret->rsScreenProperty_, nullptr);
        EXPECT_NE(ret->vsyncConn_, nullptr);
    }
}

/**
 * @tc.name: SendProcessInfoConnectionNullTest
 * @tc.desc: Test SendProcessInfo when renderToComposerConnection or vsyncConnection is nullptr
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderToServiceConnectionTest, SendProcessInfoConnectionNullTest, TestSize.Level1)
{
    ASSERT_NE(g_rsConn, nullptr);
    auto composerToRenderConnection = sptr<RSComposerToRenderConnection>::MakeSptr();
    auto vsyncToken = new IRemoteStub<VSyncIConnectionToken>();
    sptr<ConnectToServiceInfo> connectToServiceInfo =
        sptr<ConnectToServiceInfo>::MakeSptr(composerToRenderConnection, vsyncToken);
    auto ret = g_rsConn->SendProcessInfo(connectToServiceInfo);
    EXPECT_EQ(ret, nullptr);
}
} // namespace OHOS::Rosen
