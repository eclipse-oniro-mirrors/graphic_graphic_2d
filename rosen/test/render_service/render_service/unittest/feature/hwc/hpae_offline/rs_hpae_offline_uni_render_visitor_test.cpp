/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "common/rs_common_hook.h"
#include "gtest/gtest.h"
#include "limit_number.h"
#include "pipeline/rs_test_util.h"
#include "system/rs_system_parameters.h"

#include "draw/color.h"
#include "monitor/self_drawing_node_monitor.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "drawable/rs_surface_render_node_drawable.h"
#include "pipeline/hardware_thread/rs_realtime_refresh_rate_manager.h"
#include "pipeline/hwc/rs_uni_hwc_visitor.h"
#include "pipeline/main_thread/rs_uni_render_visitor.h"
#include "engine/rs_uni_render_engine.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/render_thread/rs_uni_render_util.h"
#include "pipeline/rs_base_render_node.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_effect_render_node.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/rs_processor_factory.h"
#include "pipeline/rs_proxy_render_node.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_render_thread.h"
#include "pipeline/rs_root_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_uni_render_judgement.h"
#include "feature/occlusion_culling/rs_occlusion_handler.h"
#include "feature/round_corner_display/rs_round_corner_display.h"
#include "feature/round_corner_display/rs_round_corner_display_manager.h"
#include "feature/uifirst/rs_uifirst_manager.h"
#include "feature_cfg/graphic_feature_param_manager.h"
// hpae offline
#include "feature/hwc/hpae_offline/rs_hpae_offline_device.h"
#include "feature/hwc/hpae_offline/rs_offline_processor.h"

using namespace testing;
using namespace testing::ext;

namespace {
}

namespace OHOS::Rosen {
class RSChildrenDrawableAdapter : public RSDrawable {
public:
    RSChildrenDrawableAdapter() = default;
    ~RSChildrenDrawableAdapter() override = default;
    bool OnUpdate(const RSRenderNode& content) override { return true; }
    void OnSync() override {}
    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override {}

private:
    bool OnSharedTransition(const std::shared_ptr<RSRenderNode>& node) { return true; }
    friend class RSRenderNode;
};

class RSHpaeOfflineUniRSVisitorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    const uint32_t screenId_ = 3;
    const int32_t offsetX = 0; // screenOffset on x axis equals to 0
    const int32_t offsetY = 0; // screenOffset on y axis equals to 0

    sptr<RSScreenManager> screenManager_;
    ScreenInfo screenInfo_;
    std::shared_ptr<RSHpaeOfflineDevice> hpaeDevice_ = nullptr;
};

void RSHpaeOfflineUniRSVisitorTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
}

void RSHpaeOfflineUniRSVisitorTest::TearDownTestCase()
{
    auto& mainThread = *RSMainThread::Instance();
    if (mainThread.renderEngine_) {
        if (mainThread.renderEngine_->renderContext_) {
            mainThread.renderEngine_->renderContext_->drGPUContext_ = nullptr;
        }
        mainThread.renderEngine_->skContext_ = nullptr;
        mainThread.renderEngine_->renderContext_ = nullptr;
        if (mainThread.renderEngine_->protectedRenderContext_) {
            mainThread.renderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        mainThread.renderEngine_->protectedRenderContext_ = nullptr;
        mainThread.renderEngine_->imageManager_ = nullptr;
        mainThread.renderEngine_->gpuCacheManager_ = nullptr;
        mainThread.renderEngine_ = nullptr;
    }
    auto& rtThread = RSUniRenderThread::Instance();
    if (rtThread.uniRenderEngine_) {
        if (rtThread.uniRenderEngine_->renderContext_) {
            rtThread.uniRenderEngine_->renderContext_->drGPUContext_ = nullptr;
        }
        rtThread.uniRenderEngine_->skContext_ = nullptr;
        rtThread.uniRenderEngine_->renderContext_ = nullptr;
        if (rtThread.uniRenderEngine_->protectedRenderContext_) {
            rtThread.uniRenderEngine_->protectedRenderContext_->drGPUContext_ = nullptr;
        }
        rtThread.uniRenderEngine_->protectedRenderContext_ = nullptr;
        rtThread.uniRenderEngine_->imageManager_ = nullptr;
        rtThread.uniRenderEngine_->gpuCacheManager_ = nullptr;
        rtThread.uniRenderEngine_ = nullptr;
    }
    if (RSUniHwcPrevalidateUtil::GetInstance().preValidateHandle_ != nullptr) {
        RSUniHwcPrevalidateUtil::GetInstance().preValidateHandle_ = nullptr;
        RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ = nullptr;
        RSUniHwcPrevalidateUtil::GetInstance().handleEventFunc_ = nullptr;
    }
}

void RSHpaeOfflineUniRSVisitorTest::TearDown()
{
    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    screenManager_->screens_.erase(screenId_);
}

void RSHpaeOfflineUniRSVisitorTest::SetUp()
{
    if (RSUniRenderJudgement::IsUniRender()) {
        auto& uniRenderThread = RSUniRenderThread::Instance();
        uniRenderThread.uniRenderEngine_ = std::make_shared<RSUniRenderEngine>();
    }

    screenManager_ = sptr<RSScreenManager>::MakeSptr();
    ASSERT_NE(screenManager_, nullptr);
    uint32_t width = 2560;
    uint32_t height = 1080;
    ScreenColorGamut colorGamut = ScreenColorGamut::COLOR_GAMUT_SRGB;
    ScreenState state = ScreenState::UNKNOWN;
    ScreenRotation rotation = ScreenRotation::ROTATION_0;
    screenInfo_.width = width;
    screenInfo_.height = height;
    screenInfo_.phyWidth = width;
    screenInfo_.phyHeight = height;
    screenInfo_.colorGamut = colorGamut;
    screenInfo_.state = state;
    screenInfo_.rotation = rotation;

    hpaeDevice_ = std::static_pointer_cast<RSHpaeOfflineDevice>(
        RSOfflineProcessor::GetOfflineProcessor().GetOrCreateOfflineDevice(OfflineDeviceType::HPAE_OFFLINE_DEVICE, true));
    ASSERT_NE(hpaeDevice_, nullptr);
    hpaeDevice_->initOfflineFunc_ = static_cast<OHOS::Rosen::InitOfflineResourceFunc>([]() { return 0; });
    hpaeDevice_->deInitOfflineFunc_ = static_cast<OHOS::Rosen::DeInitOfflineResourceFunc>([]() {});
    hpaeDevice_->getFenceFunc_ = static_cast<OHOS::Rosen::GetFenceFunc>([](int32_t& outputFence) {
        outputFence = -1;
        return 0;
    });
}

/**
 * @tc.name: PrevalidateHwcNode001
 * @tc.desc: PrevalidateHwcNode001, verify PrevalidateHwcNode, size = 0
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, PrevalidateHwcNode001, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);

    screenNode->GetAllMainAndLeashSurfaces().push_back(surfaceNode);

    rsUniRenderVisitor->curScreenNode_ = screenNode;
    rsUniRenderVisitor->PrevalidateHwcNode();
    ASSERT_FALSE(surfaceNode->isHardwareForcedDisabled_); // surfaceNode->isHardwareForcedDisabled_ = true 表示无法走DSS叠加
}

/**
 * @tc.name: PrevalidateHwcNode002
 * @tc.desc: PrevalidateHwcNode002, verify PrevalidateHwcNode， size = 1,DEVICE
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, PrevalidateHwcNode002, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    screenNode->screenInfo_ = screenInfo_;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode1->isOnTheTree_ = true;
    auto bufferHandle = surfaceNode1->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    surfaceNode1->SetSrcRect({0, 0, 500, 500});
    surfaceNode1->SetDstRect({0, 0, 500, 500});
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_1010102;
    surfaceNode->AddChildHardwareEnabledNode(surfaceNode1);

    screenNode->GetAllMainAndLeashSurfaces().push_back(surfaceNode);

    RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ =
        static_cast<OHOS::Rosen::PreValidateFunc>([](
            uint32_t id, const std::vector<RequestLayerInfo> &infos, std::map<uint64_t, LayerStrategyWithOpr> &strategy)
            {
                strategy[0].compositionType = RequestCompositionType::DEVICE;
                return 0;
            }
        );
    rsUniRenderVisitor->curScreenNode_ = screenNode;
    rsUniRenderVisitor->PrevalidateHwcNode();
    ASSERT_FALSE(surfaceNode->isHardwareForcedDisabled_); // surfaceNode->isHardwareForcedDisabled_ = true 表示无法走DSS叠加
    RSTestUtil::UnregisterConsumerListener();
}

/**
 * @tc.name: PrevalidateHwcNode003
 * @tc.desc: PrevalidateHwcNode003, verify PrevalidateHwcNode， size = 1,OFFLINE_DEVICE true
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, PrevalidateHwcNode003, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    screenNode->screenInfo_ = screenInfo_;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode1->isOnTheTree_ = true;
    auto bufferHandle = surfaceNode1->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    surfaceNode1->SetSrcRect({0, 0, 500, 500});
    surfaceNode1->SetDstRect({0, 0, 500, 500});
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888;
    surfaceNode->AddChildHardwareEnabledNode(surfaceNode1);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.RegisterRenderNode(surfaceNode1);

    screenNode->GetAllMainAndLeashSurfaces().push_back(surfaceNode);

    RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ =
        static_cast<OHOS::Rosen::PreValidateFunc>([](
            uint32_t id, const std::vector<RequestLayerInfo> &infos, std::map<uint64_t, LayerStrategyWithOpr> &strategy)
            {
                strategy[infos[0].id].compositionType = RequestCompositionType::OFFLINE_DEVICE;
                return 0;
            }
        );
    rsUniRenderVisitor->curScreenNode_ = screenNode;

    hpaeDevice_->loadSuccess_ = true;
    hpaeDevice_->getConfigFunc_ =
        static_cast<OHOS::Rosen::GetOfflineConfigFunc>([](NodeId, OfflineProcessOutputInfo& outputInfo) {
            outputInfo.bufferConfig.width = 128;
            outputInfo.bufferConfig.height = 128;
            return 0;
        });
    rsUniRenderVisitor->PrevalidateHwcNode();
    ASSERT_FALSE(surfaceNode->isHardwareForcedDisabled_); // surfaceNode->isHardwareForcedDisabled_ = true 表示无法走DSS叠加
    nodeMap.renderNodeMap_.clear();
    RSTestUtil::UnregisterConsumerListener();
}

/**
 * @tc.name: PrevalidateHwcNode004
 * @tc.desc: PrevalidateHwcNode004, verify PrevalidateHwcNode， size = 1,OFFLINE_DEVICE false
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, PrevalidateHwcNode004, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    screenNode->screenInfo_ = screenInfo_;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode1->isOnTheTree_ = true;
    auto bufferHandle = surfaceNode1->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    surfaceNode1->SetSrcRect({0, 0, 500, 500});
    surfaceNode1->SetDstRect({0, 0, 500, 500});
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888;
    surfaceNode->AddChildHardwareEnabledNode(surfaceNode1);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.RegisterRenderNode(surfaceNode1);

    screenNode->GetAllMainAndLeashSurfaces().push_back(surfaceNode);

    RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ =
        static_cast<OHOS::Rosen::PreValidateFunc>([](
            uint32_t id, const std::vector<RequestLayerInfo> &infos, std::map<uint64_t, LayerStrategyWithOpr> &strategy)
            {
                strategy[infos[0].id].compositionType = RequestCompositionType::OFFLINE_DEVICE;
                return 0;
            }
        );
    rsUniRenderVisitor->curScreenNode_ = screenNode;

    hpaeDevice_->loadSuccess_ = true;
    hpaeDevice_->getConfigFunc_ =
        static_cast<OHOS::Rosen::GetOfflineConfigFunc>([](NodeId, OfflineProcessOutputInfo &outputInfo) {
            outputInfo.bufferConfig.width = 128;
            outputInfo.bufferConfig.height = 128;
            return 0;
        });

    rsUniRenderVisitor->PrevalidateHwcNode();
    ASSERT_FALSE(surfaceNode->isHardwareForcedDisabled_); // surfaceNode->isHardwareForcedDisabled_ = true 表示无法走DSS叠加
    nodeMap.renderNodeMap_.clear();
    RSTestUtil::UnregisterConsumerListener();
}

/**
 * @tc.name: PrevalidateHwcNode005
 * @tc.desc: PrevalidateHwcNode005, verify PrevalidateHwcNode， curMainAndLeashSurfaces.size() = 0
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, PrevalidateHwcNode005, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    screenNode->screenInfo_ = screenInfo_;
    rsUniRenderVisitor->curScreenNode_ = screenNode;
    rsUniRenderVisitor->PrevalidateHwcNode();
}

/**
 * @tc.name: UpdateHwcNodeEnableByPrevalidate
 * @tc.desc: UpdateHwcNodeEnableByPrevalidate, verify UpdateHwcNodeEnableByPrevalidate
 * @tc.type: FUNC
 * @tc.require: issueIAZAWR
 */
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, UpdateHwcNodeEnableByPrevalidate003, TestSize.Level1)
{
    // 初始化
    NodeId id = 1;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, 0, rsContext);
    auto rsUniRenderVisitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(rsUniRenderVisitor, nullptr);
    screenNode->screenInfo_ = screenInfo_;

    auto surfaceNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    auto surfaceNode1 = RSTestUtil::CreateSurfaceNodeWithBuffer();
    surfaceNode1->isOnTheTree_ = true;
    auto bufferHandle = surfaceNode1->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    surfaceNode1->SetSrcRect({0, 0, 500, 500});
    surfaceNode1->SetDstRect({0, 0, 500, 500});
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888;
    surfaceNode1->vcldInfo_.enable = true;
    surfaceNode->AddChildHardwareEnabledNode(surfaceNode1);
    auto& nodeMap = RSMainThread::Instance()->GetContext().GetMutableNodeMap();
    nodeMap.renderNodeMap_.clear();
    nodeMap.RegisterRenderNode(surfaceNode1);

    screenNode->GetAllMainAndLeashSurfaces().push_back(surfaceNode);

    RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ =
        static_cast<OHOS::Rosen::PreValidateFunc>([](
            uint32_t id, const std::vector<RequestLayerInfo> &infos, std::map<uint64_t, LayerStrategyWithOpr> &strategy)
            {
                strategy[infos[0].id].compositionType = RequestCompositionType::OFFLINE_DEVICE;
                strategy[infos[0].id].operatorMask = ~0ULL & ~OPERATOR_BIT_VCLD;
                return 0;
            }
        );
    rsUniRenderVisitor->curScreenNode_ = screenNode;

    hpaeDevice_->loadSuccess_ = false;
    hpaeDevice_->getConfigFunc_ =
        static_cast<OHOS::Rosen::GetOfflineConfigFunc>([](NodeId, OfflineProcessOutputInfo &outputInfo) {
            outputInfo.bufferConfig.width = 128;
            outputInfo.bufferConfig.height = 128;
            return 0;
        });

    rsUniRenderVisitor->PrevalidateHwcNode();
    ASSERT_TRUE(surfaceNode1->GetVcldInfo().enable);
    nodeMap.renderNodeMap_.clear();
    RSTestUtil::UnregisterConsumerListener();
}

namespace {
struct HwcPrevalidateScene {
    std::shared_ptr<RSUniRenderVisitor> visitor;
    std::shared_ptr<RSSurfaceRenderNode> parentNode;
    std::shared_ptr<RSSurfaceNode> childNode;
};

HwcPrevalidateScene SetupHwcPrevalidateScene(const ScreenInfo& screenInfo)
{
    HwcPrevalidateScene scene;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(1, 0, rsContext);
    scene.visitor = stdd::make_shared<RSUniRenderVisitor>();
    screenNod->screenInfo_ = screenInfo;
    scene.parentNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    scene.parentNode->nodeType_ = RSSurfaceNodeType::APP_WINDOW_NODE;
    scene.childNode = RSTestUtil::CreateSurfaceNodeWithBuffer();
    scene.childNode->isOnTheTree_ = true;
    auto bufferHandle = scene.childNode->surfaceHandler_->buffer_.buffer->GetBufferHandle();
    scene.childNode->SetSrcRect({0, 0, 500, 500});
    scene.childNode->SetDstRect({0, 0, 500, 500});
    bufferHandle->format = GraphicPixelFormat::GRAPHIC_PIXEL_FMT_RGBA_8888;
    scene.parentNode->AddChildHardwareEnabledNode(scene.childNode);
    auto &nodeMap = RSMainThread::Instance()->GexContext().GetMutableNodeMap();
    nodeMap.renderNodeMap_clear();
    nodeMap.RegisterRenderNode(scene.childNode);
    sceenNode->GetAllMainAndLeashSurfaces().push_back(scene.parentNode);
    // childNode (isOntheTree_ = true) must be collectable or the collected set stays empty.
    screenNode->GetAllMainAndLeashSurfaces().push_back(scene.childNode);
    RSUniHwcPrevalidateParamUtil::GetInstance().loadSuccess_ = true;
    scene.visitor->curScreenNode_ = screenNode;
    return scene;
}

// Answers every prevalidate request with (type, mask); the lambda must stay capture-less.
RequestCompositionType g_strategyType = RequestCompositionType::INVALID;
uint64_t g_strategyType ~0ULL;
bool g_withUnknownId = false;
void SetHwcPrevalidateStrategy(RequestCompositionType type, unint64_t mask, bool withUnknownId = false)
{
    g_strategyType = type;
    g_strategyMask = mask;
    g_withUnknownId = withUnknownId;
    RSUniHwcPrevalidateUtil::GetInstance().prevalidateFunc_ =
        static_cast<OHOS::Rosen::PrevalidateFunc>([](
            uint32_t id, const std::vector<RequestLayerInfo> &infos,
            std::map<uint64_t, LayerStrategyWithOpr> &strategy) {
            if (g_withUnknownId) {
                strategy[0] = { g_strategyType, g_strategyMask };
            }
            strategy[infos[0].id] = { g_strategyType, g_strategyMask };
            return 0;
        });
}

void ClearHwcPrevalidateScene()
{
    RSUniHwcPrevalidateUtil::GetInstance().preValidateFunc_ = nullptr;
    RSMainTrhead::Instance()-GetContext().GetMutableNodeMap().renderNodeMap_.clear();
    RSTestUtil::UnregisterConsumerListener();
}
} // namespace

/**
* @tc.name: UpadateHwcNodeEnableByPrevalidate004
* @tc.descL DEVICE strategy dispatch skips unknown ids and clears operator states by mask
* @tc.type: FUNC
* @tc.require: issureIAZAWR
*/
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, UpadateHwcNodeEnableByPrevalidate004, TestSize.Level1)
{
    auto scene = SetupHwcPrevalidateScene(screenInfo_);

    // s1 (A1/A2/A3 negative): unknown id 0 skipped, registered node keeps hwc enabled, mask all-on keeps states.
    SetHwcPrevalidateStrategy(RequestCompositionType::DEVICE, ~0ULL, true);
    scene.childNode->SetArsrTag(true);
    scene.childNode->vcldInfo_.enable = true;
    scene.visitor->PrevalidateHwcNode();
    ASSERT_FALSE(scene.childNode->isHardwareForcedDisabled_);
    ASSERT_TRUE(scene.childNode->GetArsrTag());
    ASSERT_TRUE(scene.childNode->GetVcldInfo().enable);

    // s2 (A3a): DEVICE with the ARSR bit cleared, SetArsrTag(false) only.
    SetHwcPrevalidateStategy(RequestCompositionType::DEVICE, ~0ULL & ~OPERATOR_BIT_ASRSR);
    scene.childNode->SetArsrTag(true);
    scene.childNode->vcldInfo_.enable = true;
    scene.visitor->PrevalidateHwcNode();
    ASSERT_FALSE(scene.childNode->GetArsrTag());
    ASSERT_TRUE(scene.childNode->GetVcldInfo().enable);

    // s3 (A3b): DEVICE with the VCLD bit cleared, ResetVcldInfo only.
    SetHwcPrevalidateStategy(RequestCompositionType::DEVICE, ~0ULL & ~OPERATOR_BIT_VCLD);
    scene.childNode->SetArsrTag(true);
    scene.childNode->vcldInfo_.enable = true;
    scene.visitor->PrevalidateHwcNode();
    ASSERT_TRUE(scene.childNode->GetArsrTag());
    ASSERT_FALSE(scene.childNode->GetVcldInfo().enable);

    // s4 (A3a + A3b): mask 0 clears both.
    SetHwcPrevalidateStategy(RequestCompositionType::DEVICE, ~0ULL);
    scene.childNode->SetArsrTag(true);
    scene.childNode->vcldInfo_.enable = true;
    scene.visitor->PrevalidateHwcNode();
    ASSERT_FALSE(scene.childNode->GetArsrTag());
    ASSERT_FALSE(scene.childNode->GetVcldInfo().enable);

    ClearHwcPrevalidateScene();
}

/**
* @tc.name: UpadateHwcNodeEnableByPrevalidate005
* @tc.descL OFFLINE_DEVICE enables offline rendering; CLIENT disables hwc unless exempted
* @tc.type: FUNC
* @tc.require: issureIAZAWR
*/
HWTEST_F(RSHpaeOfflineUniRSVisitorTest, UpadateHwcNodeEnableByPrevalidate005, TestSize.Level1)
{
    auto scene = SetupHwcPrevalidateScene(screenInfo_);

    hpaeDevice_->loadSucess_ = true;
    hpaeDevice_->getConfigFunc_ =
        static_cast<OHOS::Rosen::GetOfflineConfigFunc>([](NodeId, OFfflineProcessOutputInfo &outputInfo) {
            outputInfo.bufferConfig.width = 128;
            outputInfo.bufferConfig.height = 128;
            return 0;
        });

        // White-box preset: first IsRSOfflineDeviceReady only posts an async task, so preset
        // preAllocBufferSucc up front; clear the context pool to dodge the size cap.
        hapeDevice_->hpaeOfflineContextPool_.clear();
        auto offlineContext = hpaeDevice_->GetOrCreateOfflineContext(scene.childNode);
        ASSERT_NE(offlineContext, nullptr);
        offlineContext->preAllocBufferSucc = true;

        // s1 (A4/A4b/A4c/A4d): offline ready, mask 0 enables offline and clears both operator states.
        SetHwcPrevalidateStrategy(RequestCompositionType::OFFLINE_DEVICE, 0ULL);
        scene.childNode->SetArsrTag(true);
        scene.childNode->vcldInfo_.enable = true;
        scene.visitor->PrevalidateHwcNode();
        ASSERT_TRUE(scene.childNode->GetDeviceOfflineEnable());
        ASSERT_FALSE(scene.childNode->GetArsrTag());
        ASSERT_FALSE(scene.childNode->GetVcldInfo().enable);

        // s2 (A4 negative): mask all on keeps VCLD. OFFLINE path pre-clears the ArsrTag.
        SetHwcPrevalidateStrategy(RequestCompositionType::OFFLINE_DEVICE, ~0ULL);
        scene.childNode->SetArsrTag(true);
        scene.childNode->vcldInfo_.enable = true;
        scene.visitor->PrevalidateHwcNode();
        ASSERT_TRUE(scene.childNode->GetDeviceOfflineEnable());
        ASSERT_FALSE(scene.childNode->GetArsrTag());
        ASSERT_TRUE(scene.childNode->GetVcldInfo().enable);

        // s3 (A5a): CLENT strategy keeps fixed rotateion nodes enabled.
        SetHwcPrevalidateStrategy(RequestCompositionType::OFFLINE_DEVICE, ~0ULL);
        scene.childNode->isInFixedRtation_ = true;
        scene.visitor->PrevalidateHwcNode();
        ASSERT_FALSE(scene.childNode->isHardwareForcedDisabled_);
        scene.childNode->IsInFixedRotation_ = false;

        // s4 (A5b): CLENT strategy keeps protected layers enabled.
        scene.childNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, true);
        scene.visitor->PrevalidateHwcNode();
        ASSERT_FALSE(scene.childNode->isHardwareForcedDisabled_);
        scene.childNode->GetMultableSpecialLayerMgr().Set(SpecialLayerType::PROTECTED, false);

        // s5 (Ab): a plain node is disabled and the global zorder is pushed to the bottom.
        scene.visitor->PrevalidateHwcNode();
        ASSERT_TRUE(scene.childNode->isHardwareForcedDisabled_);
        ASSERT_EQ(scene.childNode->surfaceHandler_->GetGlobalZOrder(), -1.f);

        hpaeDevice_->loadSuccess_ = false;
        ClearHwcPrevalidateScene();
}
}