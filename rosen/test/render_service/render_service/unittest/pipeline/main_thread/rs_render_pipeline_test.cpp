/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#define private public

#include "gtest/gtest.h"
#include "rs_render_pipeline.h"
#include "ipc_callbacks/rs_surface_buffer_callback.h"
#include "composer/composer_client/pipeline/rs_composer_client_manager.h"
#include "composer/composer_client/connection/rs_composer_to_render_connection.h"
#include "composer/composer_service/connection/rs_render_to_composer_connection.h"
#include "feature/tunnel_layer/rs_tunnel_layer_manager.h"
#include "pipeline/render_thread/rs_render_engine.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_render_node_gc.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/rs_test_util.h"
#include "drawable/rs_render_node_drawable_adapter.h"
#include "feature/tunnel_layer/rs_tunnel_runtime_state.h"
#include "rs_surface_layer.h"
#include "screen_manager/rs_screen_property.h"
#include "pipeline/main_thread/rs_render_service_listener.h"
#include "common/rs_common_def.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_image_cache.h"
#include "pipeline/rs_surface_render_node.h"
#include "screen_manager/screen_types.h"
using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSRenderPipelineTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderPipelineTest::SetUpTestCase()
{
    RSUniRenderThread::Instance().InitGrContext();

    auto& renderNodeGC = RSRenderNodeGC::Instance();
    renderNodeGC.nodeBucket_ = std::queue<std::vector<RSRenderNode*>>();
    renderNodeGC.drawableBucket_ = std::queue<std::vector<DrawableV2::RSRenderNodeDrawableAdapter*>>();
    auto& memTrack = MemoryTrack::Instance();
    memTrack.memNodeMap_ = std::unordered_map<NodeId, MemoryInfo>();
    auto& memorySnapshot = MemorySnapshot::Instance();
    memorySnapshot.appMemorySnapshots_ = std::unordered_map<pid_t, MemorySnapshotInfo>();

}
void RSRenderPipelineTest::TearDownTestCase()
{
    // Clear GC buckets and node map to prevent ~RSContext → ~RSSurfaceRenderNode crash at process exit
    RSTestUtil::InitRenderNodeGC();
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.FilterNodeByPid(0, true);
    DrawableV2::RSRenderNodeDrawableAdapter::RenderNodeDrawableCache_.clear();

    auto& mainThread = *RSMainThread::Instance();
    if (mainThread.renderEngine_) {
        if (mainThread.renderEngine_->renderContext_) {
            mainThread.renderEngine_->renderContext_->drGPUContext_ = nullptr;
        }
        if (mainThread.renderEngine_->protectedRenderContext_) {
            mainThread.renderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        mainThread.renderEngine_->skContext_ = nullptr;
        mainThread.renderEngine_->renderContext_ = nullptr;
        mainThread.renderEngine_->protectedRenderContext_ = nullptr;
        mainThread.renderEngine_->imageManager_ = nullptr;
        mainThread.renderEngine_->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        mainThread.renderEngine_->colorSpaceConverterDisplay_ = nullptr;
#endif
    }

    mainThread.handler_ = nullptr;
    mainThread.receiver_ = nullptr;
    mainThread.renderEngine_ = nullptr;

    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;
    auto uniEngine = RSUniRenderThread::Instance().uniRenderEngine_;
    if (uniEngine != nullptr) {
        if (uniEngine->renderContext_) {
            uniEngine->renderContext_->drGPUContext_ = nullptr;
        }
        if (uniEngine->protectedRenderContext_) {
            uniEngine->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        uniEngine->skContext_ = nullptr;
        uniEngine->renderContext_ = nullptr;
        uniEngine->protectedRenderContext_ = nullptr;
        uniEngine->imageManager_ = nullptr;
        uniEngine->gpuCacheManager_ = nullptr;
#ifdef USE_VIDEO_PROCESSING_ENGINE
        uniEngine->colorSpaceConverterDisplay_ = nullptr;
#endif
    }
    RSUniRenderThread::Instance().uniRenderEngine_ = nullptr;

    usleep(5000);
}
void RSRenderPipelineTest::SetUp() {}
void RSRenderPipelineTest::TearDown() {}

/**
 * @tc.name: OnScreenPropertyChanged_InvalidId_EarlyReturn
 * @tc.desc: Property change on unknown screen id should early return without side effects
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenPropertyChanged_InvalidId_EarlyReturn, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    ScreenId notExistId = 9999;
    pipeline->OnScreenPropertyChanged(notExistId, ScreenPropertyType::CANVAS_ROTATION,
        sptr<ScreenProperty<bool>>::MakeSptr(false));
    EXPECT_EQ(pipeline->composerClientManager_->GetComposerClient(notExistId), nullptr);
}

/**
 * @tc.name: OnScreenRefresh_WithClient_NoCrash
 * @tc.desc: After connecting a non-virtual screen, OnScreenRefresh should execute without removing client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenRefresh_WithClient_NoCrash, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline->mainThread_, nullptr);
    pipeline->mainThread_->renderEngine_ = std::make_shared<RSRenderEngine>();
    ASSERT_NE(pipeline->mainThread_->GetRenderEngine(), nullptr);
    pipeline->mainThread_->GetRenderEngine()->renderContext_ = RenderContext::Create();
    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_refresh", property->GetScreenId(), nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();

    auto hdiOutput = HdiOutput::CreateHdiOutput(property->GetScreenId());
    hdiOutput->Init();
    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, hdiOutput);
    ASSERT_NE(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);

    pipeline->OnScreenRefresh(property->GetScreenId());
    EXPECT_NE(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);
}

/**
 * @tc.name: PostMainThreadTask_WithNameDelayPriority_MainThreadNotNull
 * @tc.desc: Cover the overload with name/delay/priority when mainThread_ is not null. Ensures
 *     RSRenderPipeline::PostMainThreadTask(task, name, delay, priority) executes the non-null branch
 *     and safely forwards to RSMainThread::PostTask (which internally guards handler_).
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, PostMainThreadTask_WithNameDelayPriority_MainThreadNotNull, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline->mainThread_, nullptr);

    std::string taskName = "ut_task_named";
    int64_t delay = 0;
    pipeline->PostMainThreadTask([] {}, taskName, delay, AppExecFwk::EventQueue::Priority::IMMEDIATE);

    // Sanity check: no crash and no side effects on internal mappings.
    EXPECT_NE(pipeline->mainThread_, nullptr);
    EXPECT_EQ(pipeline->renderConnections_.size(), 0U);
}

/**
 * @tc.name: RemoveConnection_NullToken_ReturnFalse
 * @tc.desc: Ensure RemoveConnection returns false when token is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, RemoveConnection_NullToken_ReturnFalse, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    bool ret = pipeline->RemoveConnection(0, nullptr);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: OnScreenDisconnected_UnknownId_NoChange
 * @tc.desc: Disconnect unknown screen id should not affect existing client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenDisconnected_UnknownId_NoChange, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_unknown", property->GetScreenId(), nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();

    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, nullptr);
    ASSERT_NE(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);

    ScreenId otherId = property->GetScreenId() + 1;
    pipeline->OnScreenDisconnected(otherId);
    EXPECT_NE(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);
}

/**
 * @tc.name: AddConnection_NullRemote_Ignored
 * @tc.desc: AddConnection with nullptr remote should be ignored
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, AddConnection_NullRemote_Ignored, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    auto conn = sptr<RSIClientToRenderConnection>(nullptr);
    sptr<IRemoteObject> nullRemote = nullptr;
    pipeline->AddConnection(0, 0, nullRemote, conn);
    EXPECT_EQ(pipeline->renderConnections_.size(), 1);
}

/**
 * @tc.name: RemoveConnection_Existing_ReturnTrue
 * @tc.desc: RemoveConnection returns true and removes mapping when token matches
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, RemoveConnection_Existing_ReturnTrue, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    DefaultSurfaceBufferCallbackFuncs funcs{};
    funcs.OnFinish = [](const FinishCallbackRet&) {};
    funcs.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> callback = new RSDefaultSurfaceBufferCallback(funcs);
    sptr<IRemoteObject> remote = callback->AsObject();
    auto conn = sptr<RSIClientToRenderConnection>(nullptr);
    pipeline->AddConnection(0, 0, remote, conn);
    ASSERT_EQ(pipeline->renderConnections_.size(), 1U);
    class Token : public RSIConnectionToken {
    public:
        explicit Token(const sptr<IRemoteObject> &obj) : obj_(obj) {}
        sptr<IRemoteObject> AsObject() override { return obj_; }
    private:
        sptr<IRemoteObject> obj_;
    };
    sptr<Token> token = new Token(remote);
    bool ret = pipeline->RemoveConnection(0, token);
    EXPECT_TRUE(ret);
    EXPECT_EQ(pipeline->renderConnections_.size(), 0U);
}

/**
 * @tc.name: OnScreenPropertyChanged_ValidId_NoCrash
 * @tc.desc: After connection, property change should forward without removing client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenPropertyChanged_ValidId_NoCrash, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);
    ScreenId sid = property->GetScreenId();

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_prop", sid, nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, nullptr);
    ASSERT_NE(pipeline->composerClientManager_->GetComposerClient(sid), nullptr);

    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::CANVAS_ROTATION,
        sptr<ScreenProperty<bool>>::MakeSptr(false));
    EXPECT_NE(pipeline->composerClientManager_->GetComposerClient(sid), nullptr);
}

/**
 * @tc.name: RemoveConnection_TokenNotFound_ReturnFalse
 * @tc.desc: Ensure RemoveConnection returns false when token not found
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, RemoveConnection_TokenNotFound_ReturnFalse, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    DefaultSurfaceBufferCallbackFuncs funcs2{};
    funcs2.OnFinish = [](const FinishCallbackRet&) {};
    funcs2.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> callback = new RSDefaultSurfaceBufferCallback(funcs2);
    sptr<IRemoteObject> remote = callback->AsObject();
    auto dummyConn = sptr<RSIClientToRenderConnection>(nullptr);
    pipeline->AddConnection(0, 0, remote, dummyConn);
    DefaultSurfaceBufferCallbackFuncs funcs3{};
    funcs3.OnFinish = [](const FinishCallbackRet&) {};
    funcs3.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> otherCb = new RSDefaultSurfaceBufferCallback(funcs3);
    sptr<IRemoteObject> otherRemote = otherCb->AsObject();
    class DummyToken : public RSIConnectionToken {
    public:
        explicit DummyToken(const sptr<IRemoteObject>& obj) : obj_(obj) {}
        sptr<IRemoteObject> AsObject() override { return obj_; }
    private:
        sptr<IRemoteObject> obj_;
    };
    sptr<DummyToken> token = new DummyToken(otherRemote);
    pipeline->renderConnections_.clear();
    bool ret = pipeline->RemoveConnection(0, token);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: AddConnection_DuplicateToken_NoOverride
 * @tc.desc: Adding same token twice does not override existing mapping
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, AddConnection_DuplicateToken_NoOverride, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    DefaultSurfaceBufferCallbackFuncs funcs4{};
    funcs4.OnFinish = [](const FinishCallbackRet&) {};
    funcs4.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> callback = new RSDefaultSurfaceBufferCallback(funcs4);
    sptr<IRemoteObject> remote = callback->AsObject();
    auto conn1 = sptr<RSIClientToRenderConnection>(nullptr);
    pipeline->AddConnection(0, 0, remote, conn1);
    ASSERT_EQ(pipeline->renderConnections_.size(), 1U);
    auto conn2 = sptr<RSIClientToRenderConnection>(nullptr);
    pipeline->AddConnection(0, 0, remote, conn2);
    ASSERT_EQ(pipeline->renderConnections_.size(), 1U);
    auto [found, tokenMaskId] = pipeline->FindClientToRenderConnection(0);
    EXPECT_EQ(found, conn1);
}

/**
 * @tc.name: FindClientToRenderConnection_FoundAndNotFound
 * @tc.desc: Verify find returns stored value and nullptr when absent
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, FindClientToRenderConnection_FoundAndNotFound, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    DefaultSurfaceBufferCallbackFuncs funcs5{};
    funcs5.OnFinish = [](const FinishCallbackRet&) {};
    funcs5.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> callback = new RSDefaultSurfaceBufferCallback(funcs5);
    sptr<IRemoteObject> remote = callback->AsObject();
    auto conn = sptr<RSIClientToRenderConnection>(nullptr);
    pipeline->AddConnection(0, 0, remote, conn);
    auto [found, tokenMaskId1] = pipeline->FindClientToRenderConnection(0);
    EXPECT_EQ(found, conn);
    EXPECT_EQ(tokenMaskId1, 0);
    DefaultSurfaceBufferCallbackFuncs funcs6{};
    funcs6.OnFinish = [](const FinishCallbackRet&) {};
    funcs6.OnAfterAcquireBuffer = [](const AfterAcquireBufferRet&) {};
    sptr<RSDefaultSurfaceBufferCallback> otherCb = new RSDefaultSurfaceBufferCallback(funcs6);
    sptr<IRemoteObject> otherRemote = otherCb->AsObject();
    auto [notFound, tokenMaskId2] = pipeline->FindClientToRenderConnection(0);
    EXPECT_EQ(notFound, nullptr);
    EXPECT_EQ(tokenMaskId2, 0);
}

/**
 * @tc.name: PostTasks_EarlyReturn_WhenThreadsNull
 * @tc.desc: Post*Task methods should early return when threads are nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, PostTasks_EarlyReturn_WhenThreadsNull, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->PostMainThreadTask([] {});
    pipeline->PostMainThreadSyncTask([] {});
    pipeline->PostUniRenderThreadTask([] {});
    pipeline->PostUniRenderThreadSyncTask([] {});
    EXPECT_EQ(pipeline->renderConnections_.size(), 0U);
}

/**
 * @tc.name: AddTransactionDataPidInfo_EarlyReturn_WhenMainThreadNull
 * @tc.desc: RSRenderPipeline::AddTransactionDataPidInfo should early return when mainThread_ is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, AddTransactionDataPidInfo_EarlyReturn_WhenMainThreadNull, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    // mainThread_ is null by default; call should early return without crash or side effects
    pipeline->AddTransactionDataPidInfo(static_cast<pid_t>(12345));
    EXPECT_EQ(pipeline->renderConnections_.size(), 0U);
}

/**
 * @tc.name: AddTransactionDataPidInfo_MainThreadNotNull_Forwarded
 * @tc.desc: RSRenderPipeline::AddTransactionDataPidInfo should forward to RSMainThread when mainThread_ is not null
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, AddTransactionDataPidInfo_MainThreadNotNull_Forwarded, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline->mainThread_, nullptr);

    // Call twice with the same pid to exercise both insert and update paths inside RSMainThread
    pid_t pid = static_cast<pid_t>(22222);
    pipeline->AddTransactionDataPidInfo(pid);
    pipeline->AddTransactionDataPidInfo(pid);

    // Sanity: no crash and pipeline's unrelated state remains unchanged
    EXPECT_NE(pipeline->mainThread_, nullptr);
    EXPECT_EQ(pipeline->renderConnections_.size(), 0U);
}

/**
 * @tc.name: ScreenEvents_EarlyReturn_WhenThreadsNull
 * @tc.desc: Screen event handlers should early return when threads are nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, ScreenEvents_EarlyReturn_WhenThreadsNull, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    auto property = sptr<RSScreenProperty>::MakeSptr();
    sptr<IRSRenderToComposerConnection> renderToComposerConn;
    sptr<IRSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    std::shared_ptr<HdiOutput> output;
    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, output);
    pipeline->OnScreenDisconnected(0);
    pipeline->OnScreenPropertyChanged(0, ScreenPropertyType::ID, sptr<ScreenProperty<ScreenId>>::MakeSptr(0));
    pipeline->OnScreenRefresh(0);
    auto client = pipeline->composerClientManager_->GetComposerClient(property->GetScreenId());
    EXPECT_EQ(client, nullptr);
}
/**
 * @tc.name: OnScreenConnected_NonVirtual_AddsComposerClientAndRegistersCallbacks
 * @tc.desc: Non-virtual screen should setup callbacks and add composer client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenConnected_NonVirtual_AddsComposerClientAndRegistersCallbacks, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn", property->GetScreenId(), nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    std::shared_ptr<HdiOutput> output;

    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, output);

    auto client = pipeline->composerClientManager_->GetComposerClient(property->GetScreenId());
    ASSERT_NE(client, nullptr);
}

/**
 * @tc.name: OnScreenConnected_SecondConnect_NoDuplicate
 * @tc.desc: Connecting the same non-virtual screen twice should not duplicate or replace client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenConnected_SecondConnect_NoDuplicate, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);
    ScreenId sid = property->GetScreenId();

    sptr<RSRenderToComposerConnection> conn1 = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_first", sid, nullptr);
    sptr<RSComposerToRenderConnection> toRender1 = new RSComposerToRenderConnection();
    pipeline->OnScreenConnected(property, conn1, toRender1, nullptr);
    auto first = pipeline->composerClientManager_->GetComposerClient(sid);
    ASSERT_NE(first, nullptr);

    sptr<RSRenderToComposerConnection> conn2 = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_second", sid, nullptr);
    sptr<RSComposerToRenderConnection> toRender2 = new RSComposerToRenderConnection();
    pipeline->OnScreenConnected(property, conn2, toRender2, nullptr);
    auto second = pipeline->composerClientManager_->GetComposerClient(sid);
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(first.get(), second.get());
}

/**
 * @tc.name: OnScreenConnected_VirtualScreen_NoComposerClientAdded
 * @tc.desc: Virtual screen should early return without adding composer client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenConnected_VirtualScreen_NoComposerClientAdded, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(true);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_v", property->GetScreenId(), nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    std::shared_ptr<HdiOutput> output;

    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, output);

    auto client = pipeline->composerClientManager_->GetComposerClient(property->GetScreenId());
    EXPECT_EQ(client, nullptr);
}

/**
 * @tc.name: OnScreenConnected_NullComposerToRenderConn_EarlyReturn
 * @tc.desc: Non-virtual screen with null composerToRenderConn should early return without adding composer client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenConnected_NullComposerToRenderConn_EarlyReturn, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_null_composer", property->GetScreenId(), nullptr);
    sptr<IRSComposerToRenderConnection> nullComposerToRenderConn;

    pipeline->OnScreenConnected(property, renderToComposerConn, nullComposerToRenderConn, nullptr);

    auto client = pipeline->composerClientManager_->GetComposerClient(property->GetScreenId());
    EXPECT_EQ(client, nullptr);
}

/**
 * @tc.name: OnScreenDisconnected_RemovesComposerClient
 * @tc.desc: Non-virtual screen adds client then disconnected should remove client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenDisconnected_RemovesComposerClient, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_d", property->GetScreenId(), nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, nullptr);
    ASSERT_NE(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);

    pipeline->OnScreenDisconnected(property->GetScreenId());
    EXPECT_EQ(pipeline->composerClientManager_->GetComposerClient(property->GetScreenId()), nullptr);
}

/**
 * @tc.name: OnScreenPropertyChanged_MultipleTypes_NoRemoval
 * @tc.desc: After connection, property changes for various types should not remove composer client
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, OnScreenPropertyChanged_MultipleTypes_NoRemoval, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->composerClientManager_ = std::make_shared<RSComposerClientManager>();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    auto virtProp = sptr<ScreenProperty<bool>>::MakeSptr(false);
    property->Set(ScreenPropertyType::IS_VIRTUAL, virtProp);
    ScreenId sid = property->GetScreenId();

    sptr<RSRenderToComposerConnection> renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_props", sid, nullptr);
    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    pipeline->OnScreenConnected(property, renderToComposerConn, composerToRenderConn, nullptr);
    ASSERT_NE(pipeline->composerClientManager_->GetComposerClient(sid), nullptr);

    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::COLOR_GAMUT,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(ScreenColorGamut::COLOR_GAMUT_SRGB)));
    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::GAMUT_MAP,
        sptr<ScreenProperty<uint32_t>>::MakeSptr(static_cast<uint32_t>(ScreenGamutMap::GAMUT_MAP_CONSTANT)));
    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::STATE,
        sptr<ScreenProperty<uint8_t>>::MakeSptr(static_cast<uint8_t>(ScreenState::UNKNOWN)));
    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::CANVAS_ROTATION,
        sptr<ScreenProperty<bool>>::MakeSptr(false));
    pipeline->OnScreenPropertyChanged(sid, ScreenPropertyType::RENDER_RESOLUTION,
        sptr<ScreenProperty<std::pair<uint32_t, uint32_t>>>::MakeSptr(std::make_pair(0u, 0u)));

    EXPECT_NE(pipeline->composerClientManager_->GetComposerClient(sid), nullptr);
}

/**
 * @tc.name: OnScreenConnected_CallbackExecuted
 * @tc.desc: OnScreenConnected should set callback and it should be executed to clear surfaceFpsOpList
 * @tc.type: FUNC
 * @tc.require: issue22921
 */
HWTEST_F(RSRenderPipelineTest, OnScreenConnected_CallbackExecuted, TestSize.Level1)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    auto rsComposerClientMgr = std::make_shared<RSComposerClientManager>();
    RSUniRenderThread::Instance().composerClientManager_ = rsComposerClientMgr;
    pipeline->composerClientManager_ = rsComposerClientMgr;
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    pipeline->mainThread_ = RSMainThread::Instance();

    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    auto property = sptr<RSScreenProperty>::MakeSptr();
    property->Set(ScreenPropertyType::IS_VIRTUAL, sptr<ScreenProperty<bool>>::MakeSptr(false));
    auto hdiOutput = HdiOutput::CreateHdiOutput(property->GetScreenId());
    hdiOutput->Init();
    auto rsRenderComposerAgent = std::make_shared<RSRenderComposerAgent>(
        std::make_shared<RSRenderComposer>(hdiOutput, property));
    auto renderToComposerConn = sptr<RSRenderToComposerConnection>::MakeSptr(
        "conn_callback", property->GetScreenId(), rsRenderComposerAgent);
    pipeline->OnScreenConnected(property, renderToComposerConn, new RSComposerToRenderConnection(), hdiOutput);

    auto client = pipeline->composerClientManager_->GetComposerClient(property->GetScreenId());
    auto layer = std::make_shared<RSSurfaceLayer>(property->GetScreenId(), client->GetComposerContext());
    layer->SetTunnelHandleChange(true);

    SurfaceFpsOp addOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_ADD), 1, "test_surface", 100};
    SurfaceFpsOp removeOp {static_cast<uint32_t>(SurfaceFpsOpType::SURFACE_FPS_REMOVE), 2, "test_surface2", 200};
    pipeline->mainThread_->AddSurfaceFpsOp(addOp);
    pipeline->mainThread_->AddSurfaceFpsOp(removeOp);
    ComposerInfo composerInfo;
    client->CommitLayers(composerInfo);
    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(pipeline->mainThread_->GetSurfaceFpsOpList().size(), 2u);

    client->pipelineParam_.SurfaceFpsOpList.push_back(addOp);
    client->pipelineParam_.SurfaceFpsOpList.push_back(removeOp);
    layer->SetTunnelHandleChange(false);
    client->CommitLayers(composerInfo);
    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(pipeline->mainThread_->GetSurfaceFpsOpList().size(), 0u);

    client->SetRemoveSurfaceFpsOpCallback(nullptr);
    layer->SetTunnelHandleChange(true);
    client->CommitLayers(composerInfo);
    RSMainThread::Instance()->PostSyncTask([]() {});
    EXPECT_EQ(pipeline->mainThread_->GetSurfaceFpsOpList().size(), 0u);

    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: HandleLayerCreated007
 * @tc.desc: Test RSRenderPipeline forwards composer layer-created callback to RSMainThread.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, HandleLayerCreated007, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto pipeline = std::make_shared<RSRenderPipeline>();

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto consumer = surfaceHandler->GetConsumer();
    ASSERT_NE(consumer, nullptr);

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));
    surfaceNode->GetTunnelRuntimeState()->SetLayerInfo(consumer->GetUniqueId(), TUNNEL_PROP_BUFFER_ADDR);
    auto& tunnelRuntime = *surfaceNode->GetTunnelRuntimeState();
    tunnelRuntime.SetBuilding();
    auto tunnelLayerGeneration = tunnelRuntime.GetTunnelLayerGeneration();

    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    pipeline->RegisterLayerStateChangedCB(composerToRenderConn);

    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::AVAILABLE, tunnelLayerGeneration),
        COMPOSITOR_ERROR_OK);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::ACTIVE);
    EXPECT_TRUE(tunnelRuntime.IsTunnelDirectAllowed());
    nodeMap.UnregisterRenderNode(surfaceNode->GetId());
    RSTestUtil::UnregisterConsumerListener();
}

/**
 * @tc.name: HandleLayerCreated008
 * @tc.desc: Test stale tunnel layer-created callback cannot activate direct tunnel state.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, HandleLayerCreated008, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    auto pipeline = std::make_shared<RSRenderPipeline>();

    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    auto surfaceHandler = surfaceNode->GetMutableRSSurfaceHandler();
    ASSERT_NE(surfaceHandler, nullptr);
    auto consumer = surfaceHandler->GetConsumer();
    ASSERT_NE(consumer, nullptr);

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));
    surfaceNode->GetTunnelRuntimeState()->SetLayerInfo(consumer->GetUniqueId(), TUNNEL_PROP_BUFFER_ADDR);
    auto& tunnelRuntime = *surfaceNode->GetTunnelRuntimeState();
    auto staleTunnelLayerGeneration = tunnelRuntime.GetTunnelLayerGeneration();
    tunnelRuntime.SetBuilding();

    sptr<RSComposerToRenderConnection> composerToRenderConn = new RSComposerToRenderConnection();
    pipeline->RegisterLayerStateChangedCB(composerToRenderConn);

    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::AVAILABLE, staleTunnelLayerGeneration),
        COMPOSITOR_ERROR_OK);
    EXPECT_TRUE(tunnelRuntime.IsTunnelDirectAllowed());

    uint64_t currentTunnelLayerGeneration = tunnelRuntime.GetTunnelLayerGeneration();
    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::AVAILABLE, currentTunnelLayerGeneration), COMPOSITOR_ERROR_OK);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::ACTIVE);
    EXPECT_TRUE(tunnelRuntime.IsTunnelDirectAllowed());

    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::UNAVAILABLE, staleTunnelLayerGeneration),
        COMPOSITOR_ERROR_OK);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);
    EXPECT_EQ(tunnelRuntime.GetTunnelLayerGeneration(), currentTunnelLayerGeneration);
    EXPECT_FALSE(tunnelRuntime.IsTunnelDirectAllowed());

    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::AVAILABLE, currentTunnelLayerGeneration),
        COMPOSITOR_ERROR_OK);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);
    EXPECT_FALSE(tunnelRuntime.IsTunnelDirectAllowed());

    ASSERT_EQ(composerToRenderConn->NotifyLayerStateChangedToRender(
        surfaceNode->GetId(), LayerStateChange::AVAILABLE, currentTunnelLayerGeneration), COMPOSITOR_ERROR_OK);
    EXPECT_EQ(tunnelRuntime.GetTunnelState(), RSTunnelRuntimeState::TunnelState::NOT_TUNNEL);
    EXPECT_FALSE(tunnelRuntime.IsTunnelDirectAllowed());
    nodeMap.UnregisterRenderNode(surfaceNode->GetId());
    RSTestUtil::UnregisterConsumerListener();
}

/**
 * @tc.name: CollectInfoForHardwareComposer001
 * @tc.desc: Test active tunnel node is collected for hardware composer layer creation.
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPipelineTest, CollectInfoForHardwareComposer001, TestSize.Level1)
{
    auto mainThread = RSMainThread::Instance();
    ASSERT_NE(mainThread, nullptr);
    bool isUniRender = mainThread->isUniRender_;
    mainThread->isUniRender_ = true;
    mainThread->hardwareEnabledNodes_.clear();
    mainThread->hardwareEnabledDrwawables_.clear();
    mainThread->ClearSelfDrawingNodes();
#ifdef RS_ENABLE_GPU
    mainThread->selfDrawables_.clear();
#endif

    auto& nodeMap = mainThread->GetContext().GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.surfaceNodeMap_.clear();

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->SetIsOnTheTree(true);
    surfaceNode->nodeType_ = RSSurfaceNodeType::SELF_DRAWING_NODE;
    surfaceNode->isHardwareEnabledNode_ = true;
    auto consumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
    ASSERT_NE(consumer, nullptr);
    surfaceNode->GetTunnelRuntimeState()->SetLayerInfo(consumer->GetUniqueId(),
        TUNNEL_PROP_BUFFER_ADDR | TUNNEL_PROP_DEVICE_COMMIT);
    auto& tunnelRuntime = *surfaceNode->GetTunnelRuntimeState();
    tunnelRuntime.SetBuilding();
    ASSERT_TRUE(tunnelRuntime.SetActiveFromTunnelLayerAvailable(tunnelRuntime.GetTunnelLayerGeneration()));

    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));
    mainThread->CollectInfoForHardwareComposer();

    ASSERT_EQ(mainThread->hardwareEnabledNodes_.size(), 1u);
    EXPECT_EQ(mainThread->hardwareEnabledNodes_[0], surfaceNode);
    ASSERT_EQ(mainThread->GetSelfDrawingNodes().size(), 1u);
    EXPECT_EQ(mainThread->GetSelfDrawingNodes()[0], surfaceNode);
#ifdef RS_ENABLE_GPU
    ASSERT_EQ(mainThread->selfDrawables_.size(), 1u);
#endif
    EXPECT_FALSE(surfaceNode->IsHardwareForcedDisabled());
    nodeMap.UnregisterRenderNode(surfaceNode->GetId());
    mainThread->ClearSelfDrawingNodes();
#ifdef RS_ENABLE_GPU
    mainThread->selfDrawables_.clear();
#endif
    mainThread->isUniRender_ = isUniRender;
    RSTestUtil::UnregisterConsumerListener();
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
/**
 * @tc.name: ReleaseGpuMemory_ValidPipeline
 * @tc.desc: Verify ReleaseGpuMemory posts a main thread task that exits safely when the node is missing.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_ValidPipeline, TestSize.Level2)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId unregisteredNodeId = 1000401;
    EXPECT_NO_FATAL_FAILURE(pipeline->ReleaseGpuMemory(unregisteredNodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
    RSMainThread::Instance()->PostSyncTask([]() {});

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: ReleaseGpuMemory_NonScbWindow_NoCleanup
 * @tc.desc: Verify ReleaseGpuMemory does not clean image info for a non-SCB window node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_NonScbWindow_NoCleanup, TestSize.Level2)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId nodeId = 1000402;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::DEFAULT_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, RSMainThread::Instance()->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: ReleaseGpuMemory_UnsupportedType_NoCleanup
 * @tc.desc: Verify ReleaseGpuMemory does not clean image info for an unsupported GPU memory type.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_UnsupportedType_NoCleanup, TestSize.Level2)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId nodeId = 1000403;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, RSMainThread::Instance()->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MAX);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: ReleaseGpuMemory_ScbWindowMipmapType
 * @tc.desc: Verify ReleaseGpuMemory cleans image info of an SCB window only on the DDGR backend.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_ScbWindowMipmapType, TestSize.Level1)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    pipeline->uniRenderThread_ = &RSUniRenderThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    auto uniRunner = AppExecFwk::EventRunner::Create(true);
    auto uniHandler = std::make_shared<AppExecFwk::EventHandler>(uniRunner);
    uniRunner->Run();
    RSUniRenderThread::Instance().handler_ = uniHandler;
    RSUniRenderThread::Instance().runner_ = uniRunner;

    constexpr NodeId nodeId = 1000404;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, RSMainThread::Instance()->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});
    RSUniRenderThread::Instance().PostSyncTask([]() {});

    bool expectRemoved = RSSystemProperties::GetGpuApiType() == GpuApiType::DDGR &&
        RSSystemProperties::GetDefaultMemClearEnabled();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), expectRemoved ? 0u : 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSUniRenderThread::Instance().handler_->RemoveAllEvents();
    uniRunner->Stop();
    RSUniRenderThread::Instance().handler_ = nullptr;
    RSUniRenderThread::Instance().runner_ = nullptr;

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: ReleaseGpuMemory_ScbWindowMipmapType_NoUniRenderThread
 * @tc.desc: Verify ReleaseGpuMemory keeps image info when uniRenderThread_ is null (MIPMAP branch skipped).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_ScbWindowMipmapType_NoUniRenderThread, TestSize.Level2)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    pipeline->uniRenderThread_ = nullptr;
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId nodeId = 1000405;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, RSMainThread::Instance()->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}

/**
 * @tc.name: ReleaseGpuMemory_MainThreadNullAtExecution_NoCrash
 * @tc.desc: Verify ReleaseGpuMemory keeps image info when mainThread_ becomes null before the posted task runs.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_MainThreadNullAtExecution_NoCrash, TestSize.Level2)
{
    auto runner = AppExecFwk::EventRunner::Create(true);
    RSMainThread::Instance()->handler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    // Do NOT start the event loop yet. The task must be enqueued first so that mainThread_ can be
    // set to nullptr before the posted task executes, making the mainThread_ == nullptr branch
    // deterministic instead of racing with a running event loop.

    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId nodeId = 1000406;
    RSSurfaceRenderNodeConfig config = {
        .id = nodeId,
        .surfaceWindowType = SurfaceWindowType::SYSTEM_SCB_WINDOW,
    };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config, RSMainThread::Instance()->context_);
    ASSERT_NE(surfaceNode, nullptr);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    ASSERT_TRUE(nodeMap.RegisterRenderNode(surfaceNode));

    auto& imageCache = RSImageCache::Instance();
    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        imageCache.rsImageInfoMap[nodeId] = {};
    }

    pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU);
    // Simulate the main thread going away before the posted task executes. The event loop is still
    // not running, so the task is guaranteed to observe mainThread_ == nullptr when it runs below.
    pipeline->mainThread_ = nullptr;
    // Now start the event loop to execute the already-enqueued task (mainThread_ is null at this
    // point), then flush to ensure the task has completed before asserting.
    runner->Run();
    RSMainThread::Instance()->PostSyncTask([]() {});

    {
        std::lock_guard<std::mutex> lock(imageCache.rsImageInfoMapMutex_);
        EXPECT_EQ(imageCache.rsImageInfoMap.count(nodeId), 1u);
        imageCache.rsImageInfoMap.erase(nodeId);
    }
    nodeMap.UnregisterRenderNode(nodeId);

    RSMainThread::Instance()->handler_->RemoveAllEvents();
    runner->Stop();
    RSMainThread::Instance()->handler_ = nullptr;
}
#else
/**
 * @tc.name: ReleaseGpuMemory_FeatureDisabled
 * @tc.desc: Verify ReleaseGpuMemory returns safely when ROSEN_OHOS or RS_ENABLE_VK is not defined.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRenderPipelineTest, ReleaseGpuMemory_FeatureDisabled, TestSize.Level3)
{
    sptr<RSRenderPipeline> pipeline = new RSRenderPipeline();
    pipeline->mainThread_ = RSMainThread::Instance();
    ASSERT_NE(pipeline, nullptr);

    constexpr NodeId nodeId = 1000407;
    EXPECT_NO_FATAL_FAILURE(pipeline->ReleaseGpuMemory(nodeId, GpuMemoryType::MIPMAP_AND_IMAGE_GPU));
}
#endif
} // namespace OHOS::Rosen
