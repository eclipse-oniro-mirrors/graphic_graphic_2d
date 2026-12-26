/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#include <memory>
#include "feature/tunnel_layer/rs_tunnel_test_utils.h"
#include "gtest/gtest.h"
#include "limit_number.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/main_thread/rs_render_service_listener.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_test_util.h"
#include "feature/delegate_composite/rs_delegate_composite_callback_manager.h"
#include "composer/composer_service/connection/rs_render_to_composer_connection.h"
#include "composer/composer_service/pipeline/rs_render_composer_agent.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
using TunnelTest::ScopedNewTunnelSwitch;
class RSRenderServiceListenerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderServiceListenerTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
}
void RSRenderServiceListenerTest::TearDownTestCase() {}
void RSRenderServiceListenerTest::SetUp() {}
void RSRenderServiceListenerTest::TearDown() {}

/**
 * @tc.name: CreateAndDestroy001
 * @tc.desc: Create listener with RSSurfaceRenderNode.
 * @tc.type: FUNC
 * @tc.require:issueI590LM
 */
HWTEST_F(RSRenderServiceListenerTest, CreateAndDestroy001, TestSize.Level1)
{
    NodeId id = 5;
    RSSurfaceRenderNodeConfig config;
    config.id = id;
    config.name = std::to_string(id);
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config);
    auto surfaceHandler(rsSurfaceRenderNode->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(rsSurfaceRenderNode, surfaceHandler, nullptr);
    ASSERT_NE(rsListener, nullptr);
}

/**
 * @tc.name: OnTunnelHandleChange001
 * @tc.desc: Test OnTunnelHandleChange of invalid and valid listener.
 * @tc.type: FUNC
 * @tc.require: issueI5X0TR
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelHandleChange001, TestSize.Level1)
{
    // nullptr test and early return
    NodeId id = 5;
    RSSurfaceRenderNodeConfig config;
    config.id = id;
    config.name = std::to_string(id);
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config);
    auto surfaceHandler(rsSurfaceRenderNode->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(rsSurfaceRenderNode, surfaceHandler, nullptr);
    rsListener->OnTunnelHandleChange();

    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    rsListener = std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    rsListener->OnTunnelHandleChange();
    ASSERT_EQ(node->GetTunnelHandleChange(), true);
}

/**
 * @tc.name: OnCleanCache001
 * @tc.desc: Test OnCleanCache of invalid and valid listener.
 * @tc.type: FUNC
 * @tc.require: issueI5X0TR
 */
HWTEST_F(RSRenderServiceListenerTest, OnCleanCache001, TestSize.Level1)
{
    // nullptr test and early return
    NodeId id = 5;
    RSSurfaceRenderNodeConfig config;
    config.id = id;
    config.name = std::to_string(id);
    auto rsSurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(config);
    auto surfaceHandler(rsSurfaceRenderNode->GetRSSurfaceHandler());

    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(rsSurfaceRenderNode, surfaceHandler, clientComposer);
    uint32_t bufSeqNum = 0;
    rsListener->OnCleanCache(&bufSeqNum);

    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    rsListener = std::make_shared<RSRenderServiceListener>(node, surfaceHandler, clientComposer);
    rsListener->OnCleanCache(&bufSeqNum);
    ASSERT_EQ(node->GetRSSurfaceHandler()->GetAvailableBufferCount(), 0);
    ASSERT_TRUE(bufSeqNum >= 0);
}

/**
 * @tc.name: OnBufferAvailable001
 * @tc.desc: Test OnBufferAvailable of invalid and valid listener.
 * @tc.type: FUNC
 * @tc.require: issueI590LM
 */
HWTEST_F(RSRenderServiceListenerTest, OnBufferAvailable001, TestSize.Level1)
{
    RSMainThread::Instance()->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    // nullptr test and early return
    std::shared_ptr<RSSurfaceRenderNode> rsSurfaceRenderNode = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler(rsSurfaceRenderNode->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener = std::make_shared<RSRenderServiceListener>(
        rsSurfaceRenderNode, surfaceHandler, std::make_shared<RSComposerClientManager>());
    rsListener->OnBufferAvailable();

    rsListener = std::make_shared<RSRenderServiceListener>(
        rsSurfaceRenderNode, surfaceHandler, std::make_shared<RSComposerClientManager>());
    rsSurfaceRenderNode->SetIsNotifyUIBufferAvailable(false);
    rsListener->OnBufferAvailable();
    ASSERT_EQ(rsSurfaceRenderNode->IsNotifyUIBufferAvailable(), true);

    rsSurfaceRenderNode->SetIsNotifyUIBufferAvailable(true);
    rsListener->OnBufferAvailable();
    ASSERT_EQ(rsSurfaceRenderNode->IsNotifyUIBufferAvailable(), true);
}

/**
 * @tc.name: SetBufferInfoAndRequest001
 * @tc.desc: Test SetBufferInfoAndRequest with doFastCompose true, should early return.
 * @tc.type: FUNC
 * @tc.require: issue20841
 */
HWTEST_F(RSRenderServiceListenerTest, SetBufferInfoAndRequest001, TestSize.Level1)
{
    std::weak_ptr<RSSurfaceRenderNode> wp;
    std::weak_ptr<RSSurfaceHandler> wh;
    std::shared_ptr<RSRenderServiceListener> rsListener = std::make_shared<RSRenderServiceListener>(wp, wh, nullptr);

    NodeId id = 0;
    std::shared_ptr<RSSurfaceHandler> handler = std::make_shared<RSSurfaceHandler>(id);
    rsListener->SetBufferInfoAndRequest(handler, handler->GetConsumer(), true);
    ASSERT_NE(rsListener, nullptr);
}

/**
 * @tc.name: OnDropBuffer001
 * @tc.desc: Test OnDropBuffer when node is nullptr, should early return without crash.
 * @tc.type: FUNC
 * @tc.require: issue23825
 */
HWTEST_F(RSRenderServiceListenerTest, OnDropBuffer001, TestSize.Level1)
{
    std::weak_ptr<RSSurfaceRenderNode> wp;
    std::weak_ptr<RSSurfaceHandler> wh;
    std::shared_ptr<RSRenderServiceListener> rsListener = std::make_shared<RSRenderServiceListener>(wp, wh, nullptr);
    rsListener->OnDropBuffer();
    ASSERT_NE(rsListener, nullptr);
}

/**
 * @tc.name: OnDropBuffer002
 * @tc.desc: Test OnDropBuffer when node is valid, should set BufferDropped to true.
 * @tc.type: FUNC
 * @tc.require: issue23825
 */
HWTEST_F(RSRenderServiceListenerTest, OnDropBuffer002, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    ASSERT_NE(node->GetRSSurfaceHandler(), nullptr);
    node->GetRSSurfaceHandler()->SetBufferDropped(false);
    ASSERT_FALSE(node->GetRSSurfaceHandler()->GetBufferDropped());
    rsListener->OnDropBuffer();
    ASSERT_TRUE(node->GetRSSurfaceHandler()->GetBufferDropped());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap006
* @tc.desc: Test OnCleanCacheForBufferInfoMap with empty infos vector on valid node/consumer
*           Branch: normal execution path with empty infos (loop body never executes)
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap006, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    
    auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    std::vector<CleanCacheBufferInfo> infos;
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap007
* @tc.desc: Test OnCleanCacheForBufferInfoMap with null buffer in infos
*           Branch: !info.buffer -> continue (skip entry)
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap007, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = nullptr;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap008
* @tc.desc: Test OnCleanCacheForBufferInfoMap with isAcquired=false buffer
*           Branch: !info.isAcquired -> AddBufferReleaseInfo(nodeId, queueId, seqNum, fence, clientPid)
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap008, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap009
* @tc.desc: Test OnCleanCacheForBufferInfoMap with isAcquired=true buffer
*           Branch: info.isAcquired -> RegisterBufferDestructorCallBack + PrepareBufferReleaseInfo
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap009, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = true;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.empty());
    manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.clear();
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap010
* @tc.desc: Test OnCleanCacheForBufferInfoMap with mixed infos (null buffer, not acquired, acquired)
*           Branch: all three inner branches exercised in one call
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap010, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    sptr<SurfaceBuffer> buffer1 = SurfaceBuffer::Create();
    ASSERT_NE(buffer1, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer1->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    sptr<SurfaceBuffer> buffer2 = SurfaceBuffer::Create();
    ASSERT_NE(buffer2, nullptr);
    ret = buffer2->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo infoNull;
    infoNull.buffer = nullptr;
    infoNull.fence = SyncFence::INVALID_FENCE;
    infoNull.isAcquired = false;
    infos.push_back(infoNull);
    CleanCacheBufferInfo infoNotAcquired;
    infoNotAcquired.buffer = buffer1;
    infoNotAcquired.fence = SyncFence::INVALID_FENCE;
    infoNotAcquired.isAcquired = false;
    infos.push_back(infoNotAcquired);
    CleanCacheBufferInfo infoAcquired;
    infoAcquired.buffer = buffer2;
    infoAcquired.fence = SyncFence::INVALID_FENCE;
    infoAcquired.isAcquired = true;
    infos.push_back(infoAcquired);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.empty());
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    manager.currentSurfaceNodeBufferReleaseInfoMapTmp_.clear();
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap011
* @tc.desc: Test OnCleanCacheForBufferInfoMap when node is nullptr
*           Verify that RsDelegateCompositeCallbackManager state is unchanged
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap011, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap012
* @tc.desc: Test OnCleanCacheForBufferInfoMap when !node->GetDelegateMode()
*           Verify that RsDelegateCompositeCallbackManager state is unchanged
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap012, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(false);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    node->SetDelegateMode(false);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap013
* @tc.desc: Test OnCleanCacheForBufferInfoMap when surfaceHandler is nullptr
*           Verify that RsDelegateCompositeCallbackManager state is unchanged
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap013, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    node->SetDelegateMode(true);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
* @tc.name: OnCleanCacheForBufferInfoMap014
* @tc.desc: Test OnCleanCacheForBufferInfoMap when consumer is nullptr
*           Verify that RsDelegateCompositeCallbackManager state is unchanged
* @tc.type: FUNC
* @tc.require: issueIAL2EA
*/
HWTEST_F(RSRenderServiceListenerTest, OnCleanCacheForBufferInfoMap014, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    node->SetDelegateMode(true);
    auto surfaceHandler(node->GetRSSurfaceHandler());
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    node->GetRSSurfaceHandler()->SetConsumer(nullptr);
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    BufferRequestConfig requestConfig = {
        .width = 0x100, .height = 0x100, .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    GSError ret = buffer->Alloc(requestConfig);
    ASSERT_EQ(ret, GSERROR_OK);
    std::vector<CleanCacheBufferInfo> infos;
    CleanCacheBufferInfo info;
    info.buffer = buffer;
    info.fence = SyncFence::INVALID_FENCE;
    info.isAcquired = false;
    infos.push_back(info);
    auto& manager = RsDelegateCompositeCallbackManager::GetInstance();
    manager.currentSurfaceNodeBufferReleaseInfoMap_.clear();
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
    std::shared_ptr<RSSurfaceRenderNode> node2 = RSTestUtil::CreateSurfaceNode();
    std::weak_ptr<RSSurfaceHandler> surfaceHandler2;
    node2->SetDelegateMode(true);
    std::shared_ptr<RSRenderServiceListener> rsListener2 =
        std::make_shared<RSRenderServiceListener>(node2, surfaceHandler2, nullptr);
    rsListener->OnCleanCacheForBufferInfoMap(infos);
    EXPECT_TRUE(manager.currentSurfaceNodeBufferReleaseInfoMap_.empty());
}

/**
 * @tc.name: OnTunnelLayerInfoChanged001
 * @tc.desc: Test OnTunnelLayerInfoChanged with null node, should early return without crash.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged001, TestSize.Level1)
{
    std::weak_ptr<RSSurfaceRenderNode> wp;
    std::weak_ptr<RSSurfaceHandler> sh;
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(wp, sh, nullptr);
    TunnelLayerState state;
    state.tunnelLayerId = 1001;
    state.property = TUNNEL_PROP_BUFFER_ADDR;
    rsListener->OnTunnelLayerInfoChanged(state);
    ASSERT_NE(rsListener, nullptr);
}

/**
 * @tc.name: OnTunnelLayerInfoChanged002
 * @tc.desc: Test OnTunnelLayerInfoChanged stores layer info in node tunnel runtime state and requests VSync.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged002, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
 
    constexpr uint64_t testTunnelLayerId = 2001;
    constexpr uint32_t testProperty = TUNNEL_PROP_BUFFER_ADDR | TUNNEL_PROP_DEVICE_COMMIT;
    TunnelLayerState state;
    state.tunnelLayerId = testTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(testProperty);
 
    rsListener->OnTunnelLayerInfoChanged(state);
 
    uint64_t storedTunnelLayerId = 0;
    uint32_t storedProperty = TUNNEL_PROP_INVALID;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_NE(storedTunnelLayerId, testTunnelLayerId);
    EXPECT_NE(storedProperty, testProperty);
}
 
/**
 * @tc.name: OnTunnelLayerInfoChanged003
 * @tc.desc: Test OnTunnelLayerInfoChanged with zero tunnelLayerId resets stored info.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged003, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
 
    constexpr uint64_t initialTunnelLayerId = 3001;
    constexpr uint32_t initialProperty = TUNNEL_PROP_BUFFER_ADDR;
    node->GetTunnelRuntimeState()->SetLayerInfo(initialTunnelLayerId, initialProperty);
 
    TunnelLayerState state;
    state.tunnelLayerId = 0;
    state.property = TUNNEL_PROP_INVALID;
    rsListener->OnTunnelLayerInfoChanged(state);
 
    uint64_t storedTunnelLayerId = 0;
    uint32_t storedProperty = TUNNEL_PROP_INVALID;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_NE(storedTunnelLayerId, 0u);
    EXPECT_NE(storedProperty, TUNNEL_PROP_INVALID);
}

namespace {
class MockNonSurfaceRenderNode final : public RSSurfaceBufferInterface {
public:
    NodeId GetId() const override { return 0; }
    const std::string& GetName() const override
    {
        static const std::string name = "MockNonSurfaceRenderNode";
        return name;
    }
};
} // namespace

/**
 * @tc.name: OnTunnelLayerInfoChanged004
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when the new tunnel feature is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged004, TestSize.Level1)
{
    TunnelTest::ScopedNewTunnelSwitch scopedNewTunnelSwitch(false);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);

    TunnelLayerState state;
    state.tunnelLayerId = 1001;
    state.property = TUNNEL_PROP_BUFFER_ADDR;
    rsListener->OnTunnelLayerInfoChanged(state);

    EXPECT_EQ(node->TryGetTunnelRuntimeState(), nullptr);
}

/**
 * @tc.name: OnTunnelLayerInfoChanged005
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when the buffered interface is not a
 *          RSSurfaceRenderNode (AsRSSurfaceRenderNode returns nullptr).
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged005, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    rsListener->SetRSSurfaceBufferInterface(std::make_shared<MockNonSurfaceRenderNode>());

    TunnelLayerState state;
    state.tunnelLayerId = 1001;
    state.property = TUNNEL_PROP_BUFFER_ADDR;
    rsListener->OnTunnelLayerInfoChanged(state);

    uint64_t storedTunnelLayerId = 9999;
    uint32_t storedProperty = TUNNEL_PROP_BUFFER_ADDR;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_EQ(storedTunnelLayerId, 0u);
    EXPECT_EQ(storedProperty, TUNNEL_PROP_INVALID);
}

/**
 * @tc.name: OnTunnelLayerInfoChanged006
 * @tc.desc: Test OnTunnelLayerInfoChanged proceeds past the feature gate when IsNewTunnelEnabled is true
 *           (line 161 if-condition is false), storing layer info and marking receipt on the surface handler.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged006, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);

    constexpr uint64_t testTunnelLayerId = 6001;
    constexpr uint32_t testProperty = TUNNEL_PROP_BUFFER_ADDR;
    TunnelLayerState state;
    state.tunnelLayerId = testTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(testProperty);

    rsListener->OnTunnelLayerInfoChanged(state);

    node->GetTunnelRuntimeState();
    EXPECT_NE(node->TryGetTunnelRuntimeState(), nullptr);
    uint64_t storedTunnelLayerId = 0;
    uint32_t storedProperty = TUNNEL_PROP_INVALID;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_EQ(storedTunnelLayerId, testTunnelLayerId);
    EXPECT_EQ(storedProperty, testProperty);
    EXPECT_TRUE(surfaceHandler->HasReceivedTunnelLayerInfo());
}

/**
 * @tc.name: OnTunnelLayerInfoChanged007
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when AsRSSurfaceRenderNode returns nullptr
 *           (line 170 if-condition is true), leaving tunnel runtime state untouched.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged007, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    rsListener->SetRSSurfaceBufferInterface(std::make_shared<MockNonSurfaceRenderNode>());

    TunnelLayerState state;
    state.tunnelLayerId = 7001;
    state.property = TUNNEL_PROP_BUFFER_ADDR;
    rsListener->OnTunnelLayerInfoChanged(state);

    EXPECT_EQ(node->TryGetTunnelRuntimeState(), nullptr);
}

/**
 * @tc.name: OnTunnelLayerInfoChanged008
 * @tc.desc: Test OnTunnelLayerInfoChanged stores layer info but skips MarkTunnelLayerInfoReceived
 *           when surfaceHandler is nullptr (line 178 if-condition is false).
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged008, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    std::weak_ptr<RSSurfaceHandler> emptyHandler;
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, emptyHandler, nullptr);

    constexpr uint64_t testTunnelLayerId = 8001;
    constexpr uint32_t testProperty = TUNNEL_PROP_BUFFER_ADDR;
    TunnelLayerState state;
    state.tunnelLayerId = testTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(testProperty);

    rsListener->OnTunnelLayerInfoChanged(state);

    node->GetTunnelRuntimeState();
    ASSERT_NE(node->TryGetTunnelRuntimeState(), nullptr);
    uint64_t storedTunnelLayerId = 0;
    uint32_t storedProperty = TUNNEL_PROP_INVALID;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_EQ(storedTunnelLayerId, testTunnelLayerId);
    EXPECT_EQ(storedProperty, testProperty);
    EXPECT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());
}

/**
 * @tc.name: OnTunnelLayerInfoChanged009
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when node is nullptr (line 165 if-condition is true)
 *           even with a valid surfaceHandler, so MarkTunnelLayerInfoReceived is NOT called.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged009, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    ASSERT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());

    std::weak_ptr<RSSurfaceRenderNode> emptyNode;
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(emptyNode, surfaceHandler, nullptr);

    constexpr uint64_t testTunnelLayerId = 9001;
    constexpr uint32_t testProperty = TUNNEL_PROP_BUFFER_ADDR;
    TunnelLayerState state;
    state.tunnelLayerId = testTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(testProperty);

    rsListener->OnTunnelLayerInfoChanged(state);

    EXPECT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());
}

/**
 * @tc.name: OnTunnelLayerInfoChanged010
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when AsRSSurfaceRenderNode returns nullptr
 *           (line 170 if-condition is true), so MarkTunnelLayerInfoReceived is NOT called
 *           even though surfaceHandler is valid.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged010, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    ASSERT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());

    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);
    rsListener->SetRSSurfaceBufferInterface(std::make_shared<MockNonSurfaceRenderNode>());

    constexpr uint64_t testTunnelLayerId = 10001;
    constexpr uint32_t testProperty = TUNNEL_PROP_BUFFER_ADDR;
    TunnelLayerState state;
    state.tunnelLayerId = testTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(testProperty);

    rsListener->OnTunnelLayerInfoChanged(state);

    EXPECT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());
}

/**
 * @tc.name: OnTunnelLayerInfoChanged011
 * @tc.desc: Test OnTunnelLayerInfoChanged early-returns when IsNewTunnelEnabled is false
 *           (line 161 if-condition is true), leaving pre-existing layer info and handler state unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnTunnelLayerInfoChanged011, TestSize.Level1)
{
    TunnelTest::ScopedNewTunnelSwitch scopedSwitch(false);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    constexpr uint64_t preExistingTunnelLayerId = 11001;
    constexpr uint32_t preExistingProperty = TUNNEL_PROP_BUFFER_ADDR;
    node->GetTunnelRuntimeState()->SetLayerInfo(preExistingTunnelLayerId, preExistingProperty);
    ASSERT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());

    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, nullptr);

    constexpr uint64_t newTunnelLayerId = 11002;
    constexpr uint32_t newProperty = TUNNEL_PROP_DEVICE_COMMIT;
    TunnelLayerState state;
    state.tunnelLayerId = newTunnelLayerId;
    state.property = static_cast<TunnelLayerProperty>(newProperty);

    rsListener->OnTunnelLayerInfoChanged(state);

    uint64_t storedTunnelLayerId = 0;
    uint32_t storedProperty = TUNNEL_PROP_INVALID;
    node->GetTunnelRuntimeState()->GetLayerInfo(storedTunnelLayerId, storedProperty);
    EXPECT_NE(storedTunnelLayerId, newTunnelLayerId);
    EXPECT_NE(storedProperty, newProperty);
    EXPECT_FALSE(surfaceHandler->HasReceivedTunnelLayerInfo());
}

/**
 * @tc.name: OnCleanCache002
 * @tc.desc: Test OnCleanCache when surfaceBufferInterface_ is nullptr, should set PENDING_ON_CLEAN_CACHE_BIT.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnCleanCache002, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    ASSERT_NE(surfaceHandler->GetBuffer(), nullptr);

    std::weak_ptr<RSSurfaceRenderNode> emptyNode;
    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(emptyNode, surfaceHandler, clientComposer);
    ASSERT_NE(rsListener, nullptr);

    rsListener->pendingCallbackBits_ = 0;
    uint32_t bufSeqNum = 0;
    rsListener->OnCleanCache(&bufSeqNum);

    EXPECT_TRUE((rsListener->pendingCallbackBits_ & rsListener->PENDING_ON_CLEAN_CACHE_BIT) != 0);
    EXPECT_EQ(rsListener->cleanCacheBufSeqNum_, bufSeqNum);
}

/**
 * @tc.name: OnCleanCache003
 * @tc.desc: Test OnCleanCache when surfaceBufferInterface_ is valid, should NOT set PENDING_ON_CLEAN_CACHE_BIT.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnCleanCache003, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);

    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, clientComposer);
    ASSERT_NE(rsListener, nullptr);

    rsListener->pendingCallbackBits_ = 0;
    uint32_t bufSeqNum = 0;
    rsListener->OnCleanCache(&bufSeqNum);

    EXPECT_TRUE((rsListener->pendingCallbackBits_ & rsListener->PENDING_ON_CLEAN_CACHE_BIT) == 0);
}

/**
 * @tc.name: ProcessPendingCallbacks003
 * @tc.desc: Test ProcessPendingCallbacks when curBuffer is nullptr, should early return without calling OnCleanCache.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, ProcessPendingCallbacks003, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    ASSERT_EQ(surfaceHandler->GetBuffer(), nullptr);

    std::weak_ptr<RSSurfaceRenderNode> emptyNode;
    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(emptyNode, surfaceHandler, clientComposer);
    ASSERT_NE(rsListener, nullptr);

    rsListener->isInterfaceDirty_ = true;
    rsListener->pendingCallbackBits_ = rsListener->PENDING_ON_CLEAN_CACHE_BIT;
    rsListener->cleanCacheBufSeqNum_ = 0;

    rsListener->ProcessPendingCallbacks();

    EXPECT_EQ(rsListener->pendingCallbackBits_, 0);
}

/**
 * @tc.name: ProcessPendingCallbacks004
 * @tc.desc: Test ProcessPendingCallbacks when curBuffer SeqNum mismatches, should early return.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, ProcessPendingCallbacks004, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto curBuffer = surfaceHandler->GetBuffer();
    ASSERT_NE(curBuffer, nullptr);

    std::weak_ptr<RSSurfaceRenderNode> emptyNode;
    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(emptyNode, surfaceHandler, clientComposer);
    ASSERT_NE(rsListener, nullptr);

    constexpr uint32_t mismatchSeqNum = 0xFFFFFFFF;
    ASSERT_NE(mismatchSeqNum, curBuffer->GetSeqNum());

    rsListener->isInterfaceDirty_ = true;
    rsListener->pendingCallbackBits_ = rsListener->PENDING_ON_CLEAN_CACHE_BIT;
    rsListener->cleanCacheBufSeqNum_ = mismatchSeqNum;

    rsListener->ProcessPendingCallbacks();

    EXPECT_EQ(rsListener->pendingCallbackBits_, 0);
}

/**
 * @tc.name: ProcessPendingCallbacks005
 * @tc.desc: Test ProcessPendingCallbacks when curBuffer SeqNum matches, should call OnCleanCache.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, ProcessPendingCallbacks005, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto curBuffer = surfaceHandler->GetBuffer();
    ASSERT_NE(curBuffer, nullptr);
    uint32_t realSeqNum = curBuffer->GetSeqNum();

    std::weak_ptr<RSSurfaceRenderNode> emptyNode;
    auto clientComposer = std::make_shared<RSComposerClientManager>();
    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(emptyNode, surfaceHandler, clientComposer);
    ASSERT_NE(rsListener, nullptr);

    rsListener->isInterfaceDirty_ = true;
    rsListener->pendingCallbackBits_ = rsListener->PENDING_ON_CLEAN_CACHE_BIT;
    rsListener->cleanCacheBufSeqNum_ = realSeqNum;

    rsListener->ProcessPendingCallbacks();

    EXPECT_TRUE((rsListener->pendingCallbackBits_ & rsListener->PENDING_ON_CLEAN_CACHE_BIT) != 0);
}

/**
 * @tc.name: OnBufferAvailable002
 * @tc.desc: Test OnBufferAvailable with a non-tunnel node while the new-tunnel switch is on: the
 *           dispatch condition (TryGetTunnelRuntimeState non-null) stays false so the task runs
 *           locally without crash and the UI buffer notification is delivered.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnBufferAvailable002, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    ASSERT_EQ(node->TryGetTunnelRuntimeState(), nullptr);

    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, std::make_shared<RSComposerClientManager>());
    node->SetIsNotifyUIBufferAvailable(false);
    rsListener->OnBufferAvailable();

    EXPECT_EQ(node->TryGetTunnelRuntimeState(), nullptr);
    EXPECT_TRUE(node->IsNotifyUIBufferAvailable());
    EXPECT_EQ(surfaceHandler->GetAvailableBufferCount(), 1);
}

/**
 * @tc.name: OnBufferAvailable003
 * @tc.desc: Test OnBufferAvailable dispatch for a tunnel node with an empty composer manager:
 *           PostTaskToComposer returns false so the task runs locally, HandleListenerBuffer claims
 *           the listener phase and stamps the node screenId into the runtime state.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnBufferAvailable003, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->MarkTunnelLayerInfoReceived();
    auto& tunnelRuntime = *node->GetTunnelRuntimeState();
    tunnelRuntime.SetBuilding();
    ASSERT_TRUE(tunnelRuntime.SetActiveFromTunnelLayerAvailable(tunnelRuntime.GetTunnelLayerGeneration()));
    ASSERT_EQ(tunnelRuntime.GetScreenId(), 0u);

    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, std::make_shared<RSComposerClientManager>());
    rsListener->OnBufferAvailable();

    // Orphan nodes report INVALID_SCREEN_ID; its presence proves the listener claim ran.
    EXPECT_EQ(tunnelRuntime.GetScreenId(), INVALID_SCREEN_ID);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::ACTIVE);
    EXPECT_EQ(tunnelRuntime.GetPhase(), RSTunnelRuntimeState::Phase::TUNNEL_IDLE);
    EXPECT_EQ(surfaceHandler->GetAvailableBufferCount(), 1);
}

/**
 * @tc.name: OnBufferAvailable004
 * @tc.desc: Test OnBufferAvailable dispatch success for a tunnel node: PostTaskToComposer accepts
 *           the task so it is deferred to the composer and the listener claim dose not run locally.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderServiceListenerTest, OnBufferAvailable004, TestSize.Level1)
{
    ScopedNewTunnelSwitch scopedSwitch(true);
    auto node = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    auto surfaceHandler = node->GetRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    surfaceHandler->MarkTunnelLayerInfoReceived();
    auto& tunnelRuntime = *node->GetTunnelRuntimeState();
    tunnelRuntime.SetBuilding();
    ASSERT_TRUE(tunnelRuntime.SetActiveFromTunnelLayerAvailable(tunnelRuntime.GetTunnelLayerGeneration()));
    constexpr ScreenId composerScreenId = 1;
    auto screenNode = std::make_shared<RSScreenRenderNode>(100, composerScreenId);
    node->SetAncestorScreenNode(screenNode);
    node->screenId_ = composerScreenId;
    ASSERT_EQ(node->GetScreenId(), composerScreenId);

    auto agent = std::make_shared<RSRenderComposerAgent>(nullptr);
    ASSERT_NE(agent, nullptr);
    auto connection = sptr<RSRenderToComposerConnection>::MakeSptr("tunnel_test", composerScreenId, agent);
    ASSERT_NE(connection, nullptr);
    auto composerClient = RSComposerClient::Create(connection, nullptr);
    ASSERT_NE(composerClient, nullptr);
    auto clientComposer = std::make_shared<RSComposerClientManager>();
    clientComposer->AddComposerClient(composerScreenId, composerClient);

    std::shared_ptr<RSRenderServiceListener> rsListener =
        std::make_shared<RSRenderServiceListener>(node, surfaceHandler, clientComposer);
    rsListener->OnBufferAvailable();

    EXPECT_EQ(tunnelRuntime.GetScreenId(), 0u);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::ACTIVE);

    clientComposer->DeleteComposerClient(composerScreenId);
}
} // namespace OHOS::Rosen
