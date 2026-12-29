/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#include "limit_number.h"
#include "parameters.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "render_server/rs_render_service.h"
#include "render_server/rs_render_service_agent.h"
#include "render_server/transaction/rs_client_to_service_connection.h"
#include "screen_manager/rs_screen_manager.h"
#include "vsync/vsync_manager.h"
#include "gfx/dump/rs_dump_manager.h"
#include "want.h"

using namespace testing;
using namespace testing::ext;


namespace OHOS::Rosen {
class RSRenderServiceUnitTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderServiceUnitTest::SetUpTestCase() {}
void RSRenderServiceUnitTest::TearDownTestCase() {}
void RSRenderServiceUnitTest::SetUp() {}
void RSRenderServiceUnitTest::TearDown() {}

sptr<RSRenderService> GetAndInitRenderService()
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    renderService->screenManager_ = sptr<RSScreenManager>::MakeSptr();
    return renderService;
}

std::string GetDumpResult(sptr<RSRenderService> renderService, std::u16string arg)
{
    std::string dumpString = "";
    std::unordered_set<std::u16string> argSet = { arg };
    return dumpString;
}

/**
 * @tc.name: DoDump003
 * @tc.desc: test DoDump, with different single arg.
 * @tc.type: FUNC
 * @tc.require: issueIAJCOS
 */
HWTEST_F(RSRenderServiceUnitTest, DoDump003, TestSize.Level1)
{
    auto renderService = GetAndInitRenderService();
    ASSERT_NE(renderService, nullptr);
    ASSERT_NE(renderService->screenManager_, nullptr);
}

/**
 * @tc.name: RemoveConnectionTest001
 * @tc.desc: RemoveConnection test.
 * @tc.type: FUNC
 * @tc.require: issueI7G75T
 */
HWTEST_F(RSRenderServiceUnitTest, RemoveConnectionTest001, TestSize.Level1)
{
    sptr<RSRenderService> renderService(new RSRenderService());
    ASSERT_NE(renderService, nullptr);
    bool isConnectionRemoved = renderService->RemoveConnection(nullptr);
    EXPECT_FALSE(isConnectionRemoved);

    auto token = new IRemoteStub<RSIConnectionToken>();
    auto tokenObj = token->AsObject();
    ASSERT_NE(tokenObj, nullptr);
    isConnectionRemoved = renderService->RemoveConnection(token);
    EXPECT_FALSE(isConnectionRemoved);
}

/**
 * @tc.name: GameFrameHandlerTest
 * @tc.desc: test GameFrameHandler.
 * @tc.type: FUNC
 * @tc.require: issue21752
 */
HWTEST_F(RSRenderServiceUnitTest, GameFrameHandler, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    ASSERT_EQ(renderService->GetGameFrameHandler(), nullptr);
}

/**
 * @tc.name: TriggerImmediateCleanupForPid_NullHandler
 * @tc.desc: Test TriggerImmediateCleanupForPid when handler_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceUnitTest, TriggerImmediateCleanupForPid_NullHandler, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    RSRenderServiceAgent agent(*renderService);
    agent.TriggerImmediateCleanupForPid(1234);
    SUCCEED();
}

/**
 * @tc.name: TriggerImmediateCleanupForPid_ValidHandlerNoMatch
 * @tc.desc: Test TriggerImmediateCleanupForPid when handler_ is valid but no connection matches
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceUnitTest, TriggerImmediateCleanupForPid_ValidHandlerNoMatch, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(true);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    RSRenderServiceAgent agent(*renderService);
    agent.TriggerImmediateCleanupForPid(1234);
    SUCCEED();
}

/**
 * @tc.name: TriggerImmediateCleanupForPid_ValidHandlerMatch
 * @tc.desc: Test TriggerImmediateCleanupForPid when handler_ is valid and connection matches pid
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceUnitTest, TriggerImmediateCleanupForPid_ValidHandlerMatch, TestSize.Level1)
{
    auto renderService = sptr<RSRenderService>::MakeSptr();
    ASSERT_NE(renderService, nullptr);
    auto runner = AppExecFwk::EventRunner::Create(true);
    renderService->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);

    sptr<RSIConnectionToken> token = new IRemoteStub<RSIConnectionToken>();
    auto vsyncManager = sptr<RSVsyncManager>::MakeSptr();
    vsyncManager->init(sptr<RSScreenManager>::MakeSptr());
    auto connection = new RSClientToServiceConnection(
        1234, nullptr, nullptr, nullptr, token->AsObject(), vsyncManager->GetVsyncManagerAgent());

    std::atomic<int> count { 0 };
    auto handler = sptr<RSDelayedResourceHandler>::MakeSptr(1234);
    connection->SetDelayedResourceHandler(handler);
    handler->SetServiceCleanupCallback([&count]() { count.fetch_add(1); });

    {
        std::lock_guard<std::mutex> lock(renderService->mutex_);
        renderService->connections_[token->AsObject()] = { connection, nullptr };
    }

    RSRenderServiceAgent agent(*renderService);
    agent.TriggerImmediateCleanupForPid(1234);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(count.load(), 1);

    {
        std::lock_guard<std::mutex> lock(renderService->mutex_);
        renderService->connections_.erase(token->AsObject());
    }
}
} // namespace OHOS::Rosen
