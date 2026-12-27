/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include <gtest/gtest.h>
#include <hilog/log.h>
#include <iservice_registry.h>
#include <memory>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "consumer_surface.h"
#include "feature/hyper_graphic_manager/hgm_context.h"
#include "layer_backend/hdi_output.h"
#include "connection/rs_render_to_composer_connection.h"
#ifdef RS_ENABLE_VK
#include "vulkan_context/rs_vulkan_context.h"
#endif
#include "pipeline/rs_render_composer_agent.h"
#include "pipeline/rs_composer_client.h"
#include "pipeline/rs_render_composer_manager.h"
#include "rs_render_surface_layer.h"
#include "rs_surface_layer.h"
#include "screen_manager/rs_screen_property.h"
#include "surface_buffer_impl.h"
#include "transaction/rs_layer_transaction_data.h"

using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class RSLayerContextTest : public testing::Test {
public:
    static inline uint32_t screenId = 0;
    static inline std::shared_ptr<RSRenderComposerManager> sMgr = nullptr;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSLayerContextTest::SetUpTestCase()
{
    std::shared_ptr<AppExecFwk::EventHandler> handler = nullptr;
    sMgr = std::make_shared<RSRenderComposerManager>(handler);
}

void RSLayerContextTest::TearDownTestCase()
{
    // No global singleton; ensure manager exists and no crash occurs.
    sMgr.reset();
}
void RSLayerContextTest::SetUp() {}
void RSLayerContextTest::TearDown() {}

/**
 * @tc.name: InitContextTest
 * @tc.desc: Test RSComposerContext
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, InitContextTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    // RSComposerContext API renamed
    auto context = std::make_shared<RSComposerContext>(connect);
    EXPECT_NE(context, nullptr);

    auto handle = context->GetRSLayerTransaction();
    EXPECT_NE(handle, nullptr);
    context->rsLayerTransactionHandler_ = std::make_shared<RSLayerTransactionHandler>();
    sptr<IRSRenderToComposerConnection> connection = sptr<RSRenderToComposerConnection>::MakeSptr("test", 0, nullptr);
    context->rsLayerTransactionHandler_->SetRSComposerConnectionProxy(connection);
    EXPECT_NE(context->rsLayerTransactionHandler_->rsComposerConnection_, nullptr);
}

/**
 * @tc.name: LayerFuncTest
 * @tc.desc: Test Func CommitLayers AddRSLayer
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, LayerFuncTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(0);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    sMgr->OnScreenConnected(output, property);
    auto conn = sMgr->GetRSComposerConnection(0);
    sptr<IRSRenderToComposerConnection> ifaceConn = conn;
    auto client = RSComposerClient::Create(ifaceConn, nullptr);
    auto context = std::make_shared<RSComposerContext>(ifaceConn);
    EXPECT_NE(context, nullptr);
    std::shared_ptr<RSSurfaceLayer> layer = nullptr;
    context->AddRSLayer(layer);
    context->RemoveRSLayer(0);
    layer = std::make_shared<RSSurfaceLayer>(0, nullptr);

    context->rsLayerTransactionHandler_ = nullptr;
    context->AddRSLayer(layer);
    context->AddRSLayer(layer);
    ComposerInfo composerInfo;
    EXPECT_FALSE(context->CommitLayers(composerInfo));
    EXPECT_EQ(client->GetUnExecuteTaskNum(), 0u);

    context->rsLayerTransactionHandler_ = std::make_shared<RSLayerTransactionHandler>();
    EXPECT_FALSE(context->CommitLayers(composerInfo));
    auto rsRenderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(rsRenderComposer);
    auto composerConnection = sptr<RSRenderToComposerConnection>::MakeSptr(
        "composer_conn", 0, renderComposerAgent);
    context->rsLayerTransactionHandler_->SetRSComposerConnectionProxy(composerConnection);
    EXPECT_FALSE(context->CommitLayers(composerInfo));
    context->rsLayerTransactionHandler_->rsLayerTransactionData_ = std::make_unique<RSLayerTransactionData>();
    class FakeLayerParcel : public RSLayerParcel {
    public:
        uint16_t GetRSLayerParcelType() const override { return 0; }
        RSLayerId GetRSLayerId() const override { return 0; }
        bool Marshalling(OHOS::MessageParcel& /*parcel*/) const override { return true; }
        void ApplyRSLayerCmd(std::shared_ptr<RSRenderComposerContext> /*context*/) override {}
    };
    auto parcel = std::make_shared<FakeLayerParcel>();
    std::shared_ptr<RSLayerParcel> baseParcel = std::static_pointer_cast<RSLayerParcel>(parcel);
    context->rsLayerTransactionHandler_->AddRSLayerParcel(0, baseParcel);
    EXPECT_TRUE(context->CommitLayers(composerInfo));
    EXPECT_EQ(client->GetUnExecuteTaskNum(), 0u);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    rsRenderComposer->uniRenderEngine_ = nullptr;
}

/**
 * @tc.name: DumpLayersInfoTest
 * @tc.desc: Test Func DumpLayersInfo
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, DumpLayersInfoTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    // RSComposerContext API renamed
    auto context = std::make_shared<RSComposerContext>(connect);
    EXPECT_NE(context, nullptr);

    std::string dumpString;
    context->DumpLayersInfo(dumpString);
    std::shared_ptr<RSSurfaceLayer> layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer->SetNodeId(0);
    context->AddRSLayer(layer);
    context->DumpLayersInfo(dumpString);
    context->lastCommitLayersId_.push_back(0);
    context->DumpLayersInfo(dumpString);
}

/**
 * @tc.name: DumpCurrentFrameLayersTest
 * @tc.desc: Test Func DumpCurrentFrameLayers
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, DumpCurrentFrameLayersTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    // RSComposerContext API renamed
    auto context = std::make_shared<RSComposerContext>(connect);
    EXPECT_NE(context, nullptr);
    context->DumpCurrentFrameLayers();
    std::shared_ptr<RSSurfaceLayer> layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer->SetNodeId(0);
    context->AddRSLayer(layer);
    context->DumpCurrentFrameLayers();
}

/**
 * @tc.name: ReleaseLayerBuffersTest
 * @tc.desc: Test Func ReleaseLayerBuffers
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, ReleaseLayerBuffersTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    // RSComposerContext API renamed
    auto context = std::make_shared<RSComposerContext>(connect);
    EXPECT_NE(context, nullptr);

    GraphicPresentTimestamp timeStamp;
    std::vector<std::tuple<RSLayerId, bool, GraphicPresentTimestamp>> timestampVec;
    timestampVec.push_back({0, false, timeStamp});

    std::vector<std::tuple<RSLayerId, sptr<SurfaceBuffer>, sptr<SyncFence>>> releaseBufferFenceVec;
    releaseBufferFenceVec.push_back({0, nullptr, nullptr});
    context->ReleaseLayerBuffers(0, timestampVec, releaseBufferFenceVec);

    std::shared_ptr<RSSurfaceLayer> layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer->SetRSLayerId(0);
    context->AddRSLayer(layer);
    sptr<IConsumerSurface> surface = sptr<ConsumerSurface>::MakeSptr("test");
    layer->SetSurface(surface);
    context->ReleaseLayerBuffers(0, timestampVec, releaseBufferFenceVec);
}

/**
 * @tc.name: ClearFrameBuffersTest
 * @tc.desc: Test Func ClearFrameBuffers
 * @tc.type: FUNC
 * @tc.require: #I9NVOG
 */
HWTEST_F(RSLayerContextTest, ClearFrameBuffersTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    // RSComposerContext API renamed
    auto context = std::make_shared<RSComposerContext>(connect);
    EXPECT_NE(context, nullptr);

    context->ClearFrameBuffers();
    context->CleanLayerBufferBySurfaceId(0);
    sptr<SurfaceBuffer> sbuffer = sptr<SurfaceBufferImpl>::MakeSptr();
    context->PreAllocProtectedFrameBuffers(sbuffer);
}

/**
 * @tc.name: GetUniRsLayerTest
 * @tc.desc: Test GetUniRsLayer returns layer with uni render flag
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetUniRsLayerTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    sMgr->OnScreenConnected(output, property);
    auto conn = sMgr->GetRSComposerConnection(0);
    sptr<IRSRenderToComposerConnection> ifaceConn = conn;
    auto context = std::make_shared<RSComposerContext>(ifaceConn);
    EXPECT_NE(context, nullptr);

    EXPECT_EQ(context->GetUniRsLayer(), nullptr);

    auto layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer->SetNodeId(0);
    layer->SetUniRenderFlag(true);
    context->AddRSLayer(layer);

    auto uniLayer = context->GetUniRsLayer();
    EXPECT_NE(uniLayer, nullptr);
    EXPECT_TRUE(uniLayer->GetUniRenderFlag());
}

/**
 * @tc.name: GetUniRsLayer_NoUniRenderLayerTest
 * @tc.desc: Test GetUniRsLayer returns nullptr when no uni render layer exists
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetUniRsLayer_NoUniRenderLayerTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    sMgr->OnScreenConnected(output, property);
    auto conn = sMgr->GetRSComposerConnection(0);
    sptr<IRSRenderToComposerConnection> ifaceConn = conn;
    auto context = std::make_shared<RSComposerContext>(ifaceConn);
    EXPECT_NE(context, nullptr);

    auto layer = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer->SetNodeId(0);
    layer->SetUniRenderFlag(false);
    context->AddRSLayer(layer);

    EXPECT_EQ(context->GetUniRsLayer(), nullptr);
}

/**
 * @tc.name: GetUniRsLayer_MultipleLayersTest
 * @tc.desc: Test GetUniRsLayer returns first uni render layer when multiple layers exist
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetUniRsLayer_MultipleLayersTest, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    sMgr->OnScreenConnected(output, property);
    auto conn = sMgr->GetRSComposerConnection(0);
    sptr<IRSRenderToComposerConnection> ifaceConn = conn;
    auto context = std::make_shared<RSComposerContext>(ifaceConn);
    EXPECT_NE(context, nullptr);

    auto layer1 = std::make_shared<RSSurfaceLayer>(0, nullptr);
    layer1->SetNodeId(0);
    layer1->SetUniRenderFlag(false);
    context->AddRSLayer(layer1);

    auto layer2 = std::make_shared<RSSurfaceLayer>(1, nullptr);
    layer2->SetNodeId(1);
    layer2->SetUniRenderFlag(true);
    context->AddRSLayer(layer2);

    auto layer3 = std::make_shared<RSSurfaceLayer>(2, nullptr);
    layer3->SetNodeId(2);
    layer3->SetUniRenderFlag(true);
    context->AddRSLayer(layer3);

    auto uniLayer = context->GetUniRsLayer();
    EXPECT_NE(uniLayer, nullptr);
    EXPECT_TRUE(uniLayer->GetUniRenderFlag());
}

/**
 * @tc.name: GetOrCreateRSLayer_NoEntry_CreatesViaFactory
 * @tc.desc: Test GetOrCreateRSLayer creates layer via factory when no cached entry exists.
 *           Covers FALSE branch of `iter != rsLayers_.end()` and FALSE branch of `rsLayerFactory == nullptr`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_NoEntry_CreatesViaFactory, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 101;
    bool factoryCalled = false;
    auto layer = context->GetOrCreateRSLayer(layerId, [&factoryCalled](RSLayerId id) {
        factoryCalled = true;
        return std::shared_ptr<RSLayer>(new RSSurfaceLayer(id, nullptr));
    });
    EXPECT_TRUE(factoryCalled);
    EXPECT_NE(layer, nullptr);
    EXPECT_EQ(layer->GetRSLayerId(), layerId);
    // created layer is cached for subsequent lookups
    EXPECT_EQ(context->GetRSLayer(layerId), layer);
}

/**
 * @tc.name: GetOrCreateRSLayer_CachedEntry_NullChecker_ReturnsCached
 * @tc.desc: Test GetOrCreateRSLayer returns cached layer when entry exists, weak ptr alive and checker is null.
 *           Covers TRUE branches of `iter != rsLayers_.end()`, `rsLayer != nullptr`,
 *           `rsLayerTypeChecker == nullptr` (short-circuit of the checker call) and
 *           FALSE branches of `rsLayerFactory == nullptr` / created `rsLayer == nullptr`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_CachedEntry_NullChecker_ReturnsCached, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 102;
    auto cached = std::make_shared<RSSurfaceLayer>(layerId, nullptr);
    cached->SetRSLayerId(layerId);
    context->AddRSLayer(cached);

    bool factoryCalled = false;
    auto layer = context->GetOrCreateRSLayer(layerId, [&factoryCalled](RSLayerId id) {
        factoryCalled = true;
        return std::shared_ptr<RSLayer>(new RSSurfaceLayer(id, nullptr));
    });
    EXPECT_FALSE(factoryCalled);
    EXPECT_EQ(layer, cached);
}

/**
 * @tc.name: GetOrCreateRSLayer_CachedEntry_CheckerTrue_ReturnsCached
 * @tc.desc: Test GetOrCreateRSLayer returns cached layer when type checker accepts it.
 *           Covers FALSE branch of `rsLayerTypeChecker == nullptr` and
 *           TRUE branch of `rsLayerTypeChecker(rsLayer)`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_CachedEntry_CheckerTrue_ReturnsCached, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 103;
    auto cached = std::make_shared<RSSurfaceLayer>(layerId, nullptr);
    cached->SetRSLayerId(layerId);
    context->AddRSLayer(cached);

    bool factoryCalled = false;
    auto layer = context->GetOrCreateRSLayer(
        layerId,
        [&factoryCalled](RSLayerId id) {
            factoryCalled = true;
            return std::shared_ptr<RSLayer>(new RSSurfaceLayer(id, nullptr));
        },
        [](const std::shared_ptr<RSLayer>&) { return true; });
    EXPECT_FALSE(factoryCalled);
    EXPECT_EQ(layer, cached);
}

/**
 * @tc.name: GetOrCreateRSLayer_CachedEntry_CheckerFalse_Recreates
 * @tc.desc: Test GetOrCreateRSLayer recreates layer via factory and overwrites the stale
 *           map entry when type checker rejects the cached layer.
 *           Covers FALSE branch of `rsLayerTypeChecker(rsLayer)` (cache mismatch path).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_CachedEntry_CheckerFalse_Recreates, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 104;
    auto cached = std::make_shared<RSSurfaceLayer>(layerId, nullptr);
    cached->SetRSLayerId(layerId);
    context->AddRSLayer(cached);

    bool factoryCalled = false;
    auto layer = context->GetOrCreateRSLayer(
        layerId,
        [&factoryCalled](RSLayerId id) {
            factoryCalled = true;
            return std::shared_ptr<RSLayer>(new RSSurfaceLayer(id, nullptr));
        },
        [](const std::shared_ptr<RSLayer>&) { return false; });
    EXPECT_TRUE(factoryCalled);
    EXPECT_NE(layer, nullptr);
    EXPECT_NE(layer, cached);
    // stale entry is overwritten so the map stays consistent with the returned layer
    EXPECT_EQ(context->GetRSLayer(layerId), layer);
}

/**
 * @tc.name: GetOrCreateRSLayer_ExpiredEntry_Recreates
 * @tc.desc: Test GetOrCreateRSLayer recreates layer when the cached entry exists but its
 *           weak_ptr has expired.
 *           Covers TRUE branch of `iter != rsLayers_.end()` with FALSE branch of `rsLayer != nullptr`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_ExpiredEntry_Recreates, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 105;
    {
        auto cached = std::make_shared<RSSurfaceLayer>(layerId, nullptr);
        cached->SetRSLayerId(layerId);
        context->AddRSLayer(cached);
    } // cached layer destroyed, map entry remains but weak_ptr expired

    bool factoryCalled = false;
    auto layer = context->GetOrCreateRSLayer(layerId, [&factoryCalled](RSLayerId id) {
        factoryCalled = true;
        return std::shared_ptr<RSLayer>(new RSSurfaceLayer(id, nullptr));
    });
    EXPECT_TRUE(factoryCalled);
    EXPECT_NE(layer, nullptr);
    EXPECT_EQ(context->GetRSLayer(layerId), layer);
}

/**
 * @tc.name: GetOrCreateRSLayer_NullFactory_ReturnsNull
 * @tc.desc: Test GetOrCreateRSLayer returns nullptr and does not touch the map when the
 *           factory is nullptr.
 *           Covers TRUE branch of `rsLayerFactory == nullptr`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_NullFactory_ReturnsNull, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 106;
    auto layer = context->GetOrCreateRSLayer(layerId, nullptr);
    EXPECT_EQ(layer, nullptr);
    EXPECT_EQ(context->GetRSLayer(layerId), nullptr);
}

/**
 * @tc.name: GetOrCreateRSLayer_FactoryReturnsNull_ReturnsNull
 * @tc.desc: Test GetOrCreateRSLayer returns nullptr and does not cache anything when the
 *           factory itself returns nullptr.
 *           Covers TRUE branch of created `rsLayer == nullptr`.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSLayerContextTest, GetOrCreateRSLayer_FactoryReturnsNull_ReturnsNull, Function | SmallTest | Level2)
{
    auto output = std::make_shared<HdiOutput>(screenId);
    output->Init();
    sptr<RSScreenProperty> property = new RSScreenProperty();
    auto renderComposer = std::make_shared<RSRenderComposer>(output, property);
    auto renderComposerAgent = std::make_shared<RSRenderComposerAgent>(renderComposer);
    auto connect = sptr<RSRenderToComposerConnection>::MakeSptr("name", screenId, renderComposerAgent);
    auto context = std::make_shared<RSComposerContext>(connect);
    ASSERT_NE(context, nullptr);

    RSLayerId layerId = 107;
    RSLayerFactory nullFactory = [](RSLayerId) { return nullptr; };
    auto layer = context->GetOrCreateRSLayer(layerId, nullFactory);
    EXPECT_EQ(layer, nullptr);
    EXPECT_EQ(context->GetRSLayer(layerId), nullptr);
}
} // namespace Rosen
} // namespace OHOS