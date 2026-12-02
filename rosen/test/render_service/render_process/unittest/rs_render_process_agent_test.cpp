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

#include <refbase.h>
#include <iremote_broker.h>

#include "parameters.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "render_process/rs_render_process_agent.h"
#include "screen_manager/rs_screen_property.h"
#include "feature/image_enhance/image_enhance_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr const int WAIT_HANDLER_TIME = 1;
constexpr const int WAIT_HANDLER_TIME_COUNT = 5;
constexpr const int SLEEP_TIME = 110;
constexpr ScreenId TEST_SCREEN_ID = 0;

sptr<RSRenderProcess> renderProcess = nullptr;
sptr<RSRenderProcessAgent> g_renderProcessAgent = nullptr;
} // namespace

class RSRenderProcessAgentTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static void WaitHandlerTask();
};

void RSRenderProcessAgentTest::SetUpTestCase()
{
    renderProcess = sptr<RSRenderProcess>::MakeSptr();
    auto runner3 = OHOS::AppExecFwk::EventRunner::Create(true);
    renderProcess->runner_ = runner3;
    renderProcess->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner3);
    renderProcess->renderPipeline_ = std::make_shared<RSRenderPipeline>();
    g_renderProcessAgent = sptr<RSRenderProcessAgent>::MakeSptr(*renderProcess);
}

void RSRenderProcessAgentTest::TearDownTestCase()
{
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME));

    WaitHandlerTask();

    renderProcess->handler_ = nullptr;
    renderProcess->runner_ = nullptr;
    renderProcess = nullptr;
}

void RSRenderProcessAgentTest::WaitHandlerTask()
{
    auto count = 0;
    auto isRenderProcessRunning = !renderProcess->handler_->IsIdle();
    while (count < WAIT_HANDLER_TIME_COUNT && (isRenderProcessRunning)) {
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_HANDLER_TIME));
        count++;
    }
    if (count >= WAIT_HANDLER_TIME_COUNT) {
        renderProcess->handler_->RemoveAllEvents();
    }
}

void RSRenderProcessAgentTest::SetUp() {}
void RSRenderProcessAgentTest::TearDown() {}

namespace {} // namespace

/**
 * @tc.name: NotifyScreenConnectInfoToRenderTest001
 * @tc.desc: Test NotifyScreenConnectInfoToRender with valid screen property
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderProcessAgentTest, NotifyScreenConnectInfoToRenderTest001, TestSize.Level1)
{
    auto screenProperty = sptr<RSScreenProperty>::MakeSptr();
    screenProperty->Set<ScreenPropertyType::ID>(0);
    screenProperty->Set<ScreenPropertyType::RENDER_RESOLUTION>(std::make_pair(1920u, 1080u));
    screenProperty->Set<ScreenPropertyType::IS_VIRTUAL>(true);
    sptr<IRSRenderToComposerConnection> renderToComposerConn = nullptr;
    sptr<IRSComposerToRenderConnection> composerToRenderConn = nullptr;

    g_renderProcessAgent->NotifyScreenConnectInfoToRender(
        screenProperty, renderToComposerConn, composerToRenderConn);
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME));

    ASSERT_TRUE(g_renderProcessAgent != nullptr);
}

/**
 * @tc.name: NotifyScreenDisconnectInfoToRenderTest001
 * @tc.desc: Test NotifyScreenDisconnectInfoToRender with valid screen ID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderProcessAgentTest, NotifyScreenDisconnectInfoToRenderTest001, TestSize.Level1)
{
    g_renderProcessAgent->NotifyScreenDisconnectInfoToRender(TEST_SCREEN_ID);
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME));

    ASSERT_TRUE(g_renderProcessAgent != nullptr);
}

/**
 * @tc.name: NotifyScreenPropertyChangedInfoToRenderTest001
 * @tc.desc: Test NotifyScreenPropertyChangedInfoToRender with valid screen ID and property
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderProcessAgentTest, NotifyScreenPropertyChangedInfoToRenderTest001, TestSize.Level1)
{
    ScreenId screenId = TEST_SCREEN_ID;
    ScreenPropertyType type = ScreenPropertyType::RENDER_RESOLUTION;
    sptr<ScreenPropertyBase> screenProperty = nullptr;

    g_renderProcessAgent->NotifyScreenPropertyChangedInfoToRender(
        screenId, type, screenProperty);
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME));

    ASSERT_TRUE(g_renderProcessAgent != nullptr);
}

/**
 * @tc.name: NotifyScreenPropertyChangedInfoToRenderTest002
 * @tc.desc: Test NotifyScreenPropertyChangedInfoToRender with rotation property type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderProcessAgentTest, NotifyScreenPropertyChangedInfoToRenderTest002, TestSize.Level1)
{
    ScreenId screenId = TEST_SCREEN_ID;
    ScreenPropertyType type = ScreenPropertyType::CORRECTION;
    sptr<ScreenPropertyBase> screenProperty = nullptr;

    g_renderProcessAgent->NotifyScreenPropertyChangedInfoToRender(
        screenId, type, screenProperty);
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME));

    ASSERT_TRUE(g_renderProcessAgent != nullptr);
}
} // namespace OHOS::Rosen
