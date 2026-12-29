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

#include <cstdint>
#include <memory>

#include "feature/livedirect/rs_live_direct_channel.h"
#include "feature/livedirect/rs_live_direct_service.h"
#include "feature/livedirect/rs_live_direct_types.h"
#include "gtest/gtest.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_test_util.h"
#include "screen_manager/rs_screen.h"
#include "screen_manager/rs_screen_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class RSLiveDirectServiceTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        RSTestUtil::InitRenderNodeGC();
    }

    void SetUp() override
    {
        config_.width = 100;
        config_.height = 100;
        config_.queueSize = LIVE_DIRECT_DEFAULT_QUEUE_SIZE;
        config_.refreshRate = 60;
        // The service refuses to run main-thread-only work inline, so provide a running
        // handler for PostSyncTask. Restored in TearDown to keep the singleton clean.
        auto mainThread = RSMainThread::Instance();
        previousHandler_ = mainThread->handler_;
        previousIsUniRender_ = mainThread->isUniRender_;
        // RSMainThread::Init() is not called in this UT, so hgmRenderContext_ and mainLoop_ stay
        // uninitialized. ForceRefreshForUni (invoked by Enter/Exit) dereferences hgmRenderContext_
        // on the uni-render path, so keep it on the non-uni-render path to avoid a null deref.
        mainThread->isUniRender_ = false;
        runner_ = AppExecFwk::EventRunner::Create("RSLiveDirectServiceTest");
        ASSERT_NE(runner_, nullptr);
        runner_->Run();
        mainThread->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner_);
        // Use a unique screenId per test to avoid cross-test state on the singleton
        testScreenId_ = nextScreenId_++;
        // Register a real screen node in main thread context so FindScreenNode succeeds.
        context_ = std::make_shared<RSContext>();
        screenNode_ = std::make_shared<RSScreenRenderNode>(nextNodeId_++, testScreenId_, context_);
        screenNode_->InitRenderParams();
        RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(screenNode_);
        // Mock HDI screen so screen manager lookups do not crash.
        screenManager_ = sptr<RSScreenManager>::MakeSptr();
        auto rsScreen = std::make_shared<RSScreen>(testScreenId_);
        screenManager_->MockHdiScreenConnected(rsScreen);
    }

    void TearDown() override
    {
        auto& service = RSLiveDirectService::Instance();
        // Best-effort cleanup: exit and unregister the node.
        sptr<Surface> producerSurface = nullptr;
        service.Exit(testScreenId_);
        if (screenNode_) {
            RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(screenNode_->GetId());
        }
        RSMainThread::Instance()->handler_ = previousHandler_;
        RSMainThread::Instance()->isUniRender_ = previousIsUniRender_;
        if (runner_ != nullptr) {
            runner_->Stop();
            runner_ = nullptr;
        }
    }

protected:
    static inline ScreenId nextScreenId_ = 5000;
    static inline NodeId nextNodeId_ = 6000;
    RSLiveDirectConfig config_;
    ScreenId testScreenId_ = 0;
    std::shared_ptr<RSContext> context_;
    std::shared_ptr<RSScreenRenderNode> screenNode_;
    sptr<RSScreenManager> screenManager_;
    std::shared_ptr<AppExecFwk::EventRunner> runner_;
    std::shared_ptr<AppExecFwk::EventHandler> previousHandler_;
    bool previousIsUniRender_ = true;
};

/**
 * @tc.name: ServiceSingleton001
 * @tc.desc: Test RSLiveDirectService is a singleton.
 *           covers branch: static local singleton (line 31)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ServiceSingleton001, TestSize.Level1)
{
    auto& instance1 = RSLiveDirectService::Instance();
    auto& instance2 = RSLiveDirectService::Instance();
    EXPECT_EQ(&instance1, &instance2);
}

/**
 * @tc.name: EnterInvalidScreenId001
 * @tc.desc: Test Enter with INVALID_SCREEN_ID returns INVALID_ARG.
 *           covers branch: screenId == INVALID_SCREEN_ID (line 68-71)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterInvalidScreenId001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(INVALID_SCREEN_ID, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: EnterScreenNodeNotFound001
 * @tc.desc: Test Enter when screen node does not exist returns INVALID_ARG.
 *           covers branch: screenNode == nullptr (line 73-77)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterScreenNodeNotFound001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    ScreenId nonExistentScreen = 99999;
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(nonExistentScreen, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: EnterAlreadyActive001
 * @tc.desc: Test Enter when screen already has a live direct channel returns ALREADY_ACTIVE.
 *           covers branch: screenNode->GetLiveDirectChannel() != nullptr (line 79-82)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterAlreadyActive001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    // Pre-set a channel on the node to simulate already-active state
    RSLiveDirectConfig cfg;
    auto channel = std::make_shared<RSLiveDirectChannel>(testScreenId_, cfg);
    screenNode_->SetLiveDirectChannel(channel);
    ASSERT_NE(screenNode_->GetLiveDirectChannel(), nullptr);

    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(testScreenId_, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_ALREADY_ACTIVE);

    screenNode_->SetLiveDirectChannel(nullptr);
}

/**
 * @tc.name: EnterSuccess001
 * @tc.desc: Test Enter success path: channel created and mounted, producerSurface returned.
 *           covers branch: full success path (EnterOnMainThread)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterSuccess001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    ASSERT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
    // Set composerClientManager so ApplySkipDelay hits the non-null branch
    RSUniRenderThread::Instance().composerClientManager_ = std::make_shared<RSComposerClientManager>();

    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(testScreenId_, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
    EXPECT_NE(producerSurface, nullptr);
    // Channel is mounted immediately by Enter.
    EXPECT_NE(screenNode_->GetLiveDirectChannel(), nullptr);

    // Exit should unmount the channel and return OK.
    int32_t exitRet = service.Exit(testScreenId_);
    EXPECT_EQ(exitRet, LIVE_DIRECT_ERR_OK);
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
}

/**
 * @tc.name: EnterMainThreadUnavailable001
 * @tc.desc: Test Enter returns SERVICE_UNAVAILABLE instead of running inline when the main
 *           thread handler is unavailable (must not touch main-thread-only state off-thread).
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterMainThreadUnavailable001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    auto mainThread = RSMainThread::Instance();
    auto savedHandler = mainThread->handler_;
    mainThread->handler_ = nullptr;

    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(testScreenId_, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE);
    EXPECT_EQ(producerSurface, nullptr);
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);

    mainThread->handler_ = savedHandler;
}

/**
 * @tc.name: ExitMainThreadUnavailable001
 * @tc.desc: Test Exit returns SERVICE_UNAVAILABLE when the main thread handler is unavailable.
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ExitMainThreadUnavailable001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto savedHandler = mainThread->handler_;
    mainThread->handler_ = nullptr;

    auto& service = RSLiveDirectService::Instance();
    EXPECT_EQ(service.Exit(testScreenId_), LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE);

    mainThread->handler_ = savedHandler;
}

/**
 * @tc.name: SetRotationMainThreadUnavailable001
 * @tc.desc: Test SetRotation returns SERVICE_UNAVAILABLE when the main thread handler is unavailable.
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotationMainThreadUnavailable001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto savedHandler = mainThread->handler_;
    mainThread->handler_ = nullptr;

    auto& service = RSLiveDirectService::Instance();
    EXPECT_EQ(service.SetRotation(testScreenId_, static_cast<int32_t>(ScreenRotation::ROTATION_90)),
        LIVE_DIRECT_ERR_SERVICE_UNAVAILABLE);

    mainThread->handler_ = savedHandler;
}

/**
 * @tc.name: ExitInvalidScreenId001
 * @tc.desc: Test Exit with INVALID_SCREEN_ID returns INVALID_ARG.
 *           covers branch: screenId == INVALID_SCREEN_ID (line 119-122)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ExitInvalidScreenId001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.Exit(INVALID_SCREEN_ID);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: ExitScreenNodeNotFound001
 * @tc.desc: Test Exit when screen node does not exist returns INVALID_ARG.
 *           covers branch: screenNode == nullptr (line 124-128)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ExitScreenNodeNotFound001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.Exit(99998);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: ExitNotActive001
 * @tc.desc: Test Exit when screen has no channel returns NOT_ACTIVE.
 *           covers branch: channel == nullptr → NOT_ACTIVE
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ExitNotActive001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    ASSERT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);

    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.Exit(testScreenId_);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_NOT_ACTIVE);
}

/**
 * @tc.name: ExitAfterEnter001
 * @tc.desc: Test Exit after Enter unmounts the channel (Enter mounts synchronously on main thread).
 *           covers branch: ExitOnMainThread normal path
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, ExitAfterEnter001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    ASSERT_EQ(service.Enter(testScreenId_, config_, producerSurface), LIVE_DIRECT_ERR_OK);
    // Channel is mounted immediately by Enter.
    ASSERT_NE(screenNode_->GetLiveDirectChannel(), nullptr);

    int32_t ret = service.Exit(testScreenId_);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
}

/**
 * @tc.name: EnterSuccessNullComposerClientManager001
 * @tc.desc: Test Enter/Exit success when composerClientManager is null
 *           covers branch: ApplySkipDelay mgr == nullptr
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, EnterSuccessNullComposerClientManager001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    ASSERT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
    // Clear composerClientManager so ApplySkipDelay hits the null branch
    RSUniRenderThread::Instance().composerClientManager_ = nullptr;

    auto& service = RSLiveDirectService::Instance();
    sptr<Surface> producerSurface = nullptr;
    int32_t ret = service.Enter(testScreenId_, config_, producerSurface);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
    EXPECT_NE(producerSurface, nullptr);

    int32_t exitRet = service.Exit(testScreenId_);
    EXPECT_EQ(exitRet, LIVE_DIRECT_ERR_OK);
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
}

/**
 * @tc.name: SetRotation_InvalidScreenId001
 * @tc.desc: Test SetRotation with INVALID_SCREEN_ID returns INVALID_ARG.
 *           covers branch: screenId == INVALID_SCREEN_ID
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotation_InvalidScreenId001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.SetRotation(INVALID_SCREEN_ID, static_cast<int32_t>(ScreenRotation::ROTATION_90));
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: SetRotation_InvalidRotation001
 * @tc.desc: Test SetRotation with out-of-range rotation returns INVALID_ARG.
 *           covers branch: rotation < 0 || rotation >= INVALID_SCREEN_ROTATION
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotation_InvalidRotation001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.SetRotation(testScreenId_, static_cast<int32_t>(ScreenRotation::INVALID_SCREEN_ROTATION));
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
    ret = service.SetRotation(testScreenId_, -1);
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: SetRotation_ScreenNodeNotFound001
 * @tc.desc: Test SetRotation when screen node does not exist returns INVALID_ARG.
 *           covers branch: screenNode == nullptr
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotation_ScreenNodeNotFound001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    ScreenId nonExistentScreen = 99998;
    int32_t ret = service.SetRotation(nonExistentScreen, static_cast<int32_t>(ScreenRotation::ROTATION_180));
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_INVALID_ARG);
}

/**
 * @tc.name: SetRotation_NotActive001
 * @tc.desc: Test SetRotation when no channel is mounted returns NOT_ACTIVE.
 *           covers branch: channel == nullptr
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotation_NotActive001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    // No channel mounted on the node
    screenNode_->SetLiveDirectChannel(nullptr);
    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.SetRotation(testScreenId_, static_cast<int32_t>(ScreenRotation::ROTATION_90));
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_NOT_ACTIVE);
}

/**
 * @tc.name: SetRotation_Success001
 * @tc.desc: Test SetRotation updates the mounted channel's config.rotation.
 *           covers success path: channel->SetRotation(rotation)
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, SetRotation_Success001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    config_.rotation = static_cast<int32_t>(ScreenRotation::ROTATION_0);
    auto channel = std::make_shared<RSLiveDirectChannel>(testScreenId_, config_);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    screenNode_->SetLiveDirectChannel(channel);
    ASSERT_EQ(screenNode_->GetLiveDirectChannel()->GetConfig().rotation,
        static_cast<int32_t>(ScreenRotation::ROTATION_0));

    auto& service = RSLiveDirectService::Instance();
    int32_t ret = service.SetRotation(testScreenId_, static_cast<int32_t>(ScreenRotation::ROTATION_270));
    EXPECT_EQ(ret, LIVE_DIRECT_ERR_OK);
    EXPECT_EQ(screenNode_->GetLiveDirectChannel()->GetConfig().rotation,
        static_cast<int32_t>(ScreenRotation::ROTATION_270));

    screenNode_->SetLiveDirectChannel(nullptr);
    channel->Destroy();
}

/**
 * @tc.name: OnScreenDestroyed_NullScreenNode001
 * @tc.desc: Test OnScreenDestroyed with nullptr screenNode
 *           covers branch: screenNode == nullptr → early return
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, OnScreenDestroyed_NullScreenNode001, TestSize.Level1)
{
    auto& service = RSLiveDirectService::Instance();
    EXPECT_NO_FATAL_FAILURE(service.OnScreenDestroyed(nullptr));
}

/**
 * @tc.name: OnScreenDestroyed_WithChannel001
 * @tc.desc: Test OnScreenDestroyed when screenNode has a live direct channel
 *           covers branch: screenNode != nullptr && channel != nullptr → destroy channel
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, OnScreenDestroyed_WithChannel001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    auto channel = std::make_shared<RSLiveDirectChannel>(testScreenId_, config_);
    ASSERT_EQ(channel->Init(), LIVE_DIRECT_ERR_OK);
    screenNode_->SetLiveDirectChannel(channel);
    ASSERT_NE(screenNode_->GetLiveDirectChannel(), nullptr);

    auto& service = RSLiveDirectService::Instance();
    EXPECT_NO_FATAL_FAILURE(service.OnScreenDestroyed(screenNode_));
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
}

/**
 * @tc.name: OnScreenDestroyed_NoChannel001
 * @tc.desc: Test OnScreenDestroyed when screenNode has no live direct channel
 *           covers branch: screenNode != nullptr && channel == nullptr → skip destroy
 * @tc.type: FUNC
 * @tc.require: issueI9O4BN
 */
HWTEST_F(RSLiveDirectServiceTest, OnScreenDestroyed_NoChannel001, TestSize.Level1)
{
    ASSERT_NE(screenNode_, nullptr);
    ASSERT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);

    auto& service = RSLiveDirectService::Instance();
    EXPECT_NO_FATAL_FAILURE(service.OnScreenDestroyed(screenNode_));
    EXPECT_EQ(screenNode_->GetLiveDirectChannel(), nullptr);
}

} // namespace Rosen
} // namespace OHOS
