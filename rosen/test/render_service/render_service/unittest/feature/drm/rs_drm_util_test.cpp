/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#include "feature/drm/rs_drm_util.h"
#include "graphic_feature_param_manager.h"
#include "gtest/gtest.h"

#include "common/rs_common_def.h"
#include "common/rs_obj_abs_geometry.h"
#include "composer/composer_client/pipeline/rs_composer_client_manager.h"
#include "drawable/rs_screen_render_node_drawable.h"
#include "engine/rs_base_render_util.h"
#include "pipeline/hwc/rs_uni_hwc_visitor.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_thread.h"
#include "pipeline/rs_processor_factory.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_test_util.h"

using namespace testing;
using namespace testing::ext;

namespace {
constexpr uint32_t DEFAULT_CANVAS_WIDTH = 800;
constexpr uint32_t DEFAULT_CANVAS_HEIGHT = 600;
constexpr float CROSS_SCREEN_OFFSET_X = 3240.f;
constexpr int32_t CROSS_SCREEN_OFFSET_Y = 1854;
}

namespace OHOS::Rosen {
namespace {
struct DrmDragSample {
    float layerX;
    float layerY;
    float prepareX;
    float prepareY;
    int32_t offsetX;
    int32_t offsetY;
    GraphicIRect localDst;
    float targetX;
    float targetY;
    GraphicIRect targetDst;
    GraphicIRect croppedDst;
    GraphicIRect croppedSrc;
};

const DrmDragSample DRM_DRAG_SAMPLES[] = {
    { 460, 2, 460, 2, 0, 0, { 844, -1333, 560, 1335 }, -2, 372,
        { -2, 756, 1335, 560 }, { 0, 756, 1333, 560 }, { 2, 0, 1918, 804 } },
    { 1564, 2503, -596, 2628, 125, 2160, { -212, 1293, 560, 1335 }, 793, 1564,
        { 793, 1948, 1335, 560 }, { 793, 1948, 1335, 212 }, { 0, 0, 1920, 305 } },
    { 1032, -410, 1032, 3430, 3840, 0, { 1416, 2095, 560, 1335 }, 3706, 1015,
        { 3706, 1399, 1335, 560 }, { 3706, 1399, 134, 560 }, { 0, 0, 193, 804 } },
};
const GraphicIRect DRM_VIDEO_SRC = { 0, 0, 1920, 804 };
const GraphicIRect CONVERSION_TEST_DST = { 10, 20, 30, 40 };
constexpr float CONVERSION_TRANSLATE_X = 100.0f;
constexpr float CONVERSION_TRANSLATE_Y = 50.0f;
const Drawing::Rect DRM_SECONDARY_SCREEN(0, 0, 3840, 2160);
const Drawing::Rect DRM_PRIMARY_SCREEN(0, 0, 2472, 3296);

Drawing::Matrix MakeDrmLayerMatrix(float x, float y)
{
    Drawing::Matrix matrix;
    matrix.SetMatrix(0, 1, x, -1, 0, y, 0, 0, 1);
    return matrix;
}

void ExpectDrmRect(const GraphicIRect& actual, const GraphicIRect& expected)
{
    EXPECT_EQ(actual.x, expected.x);
    EXPECT_EQ(actual.y, expected.y);
    EXPECT_EQ(actual.w, expected.w);
    EXPECT_EQ(actual.h, expected.h);
}

void ExpectDrmLayerGeometry(const RSLayerInfo& actual, const RSLayerInfo& expected)
{
    ExpectDrmRect(actual.dstRect, expected.dstRect);
    ExpectDrmRect(actual.srcRect, expected.srcRect);
    EXPECT_TRUE(actual.matrix == expected.matrix);
    EXPECT_EQ(actual.transformType, expected.transformType);
}

void CropDrmLayer(const Drawing::Rect& screen, RSLayerInfo& layer)
{
    const auto dst = layer.dstRect;
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(dst.x, dst.y, dst.x + dst.w, dst.y + dst.h), screen, layer);
}
} // namespace

class RSDrmUtilTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    static NodeId GenerateNodeId()
    {
        static NodeId nextId = 1;
        return nextId++;
    }

    static ScreenId GenerateScreenId()
    {
        static ScreenId nextId = 1;
        return nextId++;
    }

    std::shared_ptr<DrawableV2::RSScreenRenderNodeDrawable> CreateScreenDrawable();
    std::shared_ptr<RSSurfaceRenderNode> CreateRecordedDrmNode(const Drawing::Matrix& layerMatrix,
        const Drawing::Matrix& prepareMatrix, const std::shared_ptr<RSScreenRenderNode>& screen);
    // drmNodes_ is defined in librender_service; populate it through CollectDrmNodes so the test and the
    // implementation read the same copy, not the inline-static duplicate linked into this executable.
    void RegisterNode(const std::shared_ptr<RSSurfaceRenderNode>& node);

private:
    std::vector<NodeId> registeredNodeIds_;
};

void RSDrmUtilTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
}
void RSDrmUtilTest::TearDownTestCase() {}
void RSDrmUtilTest::SetUp()
{
    RSDrmUtil::ClearDrmNodes();
}
void RSDrmUtilTest::TearDown()
{
    RSDrmUtil::ClearDrmNodes();
    for (const auto nodeId : registeredNodeIds_) {
        RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(nodeId);
    }
    registeredNodeIds_.clear();
}

void RSDrmUtilTest::RegisterNode(const std::shared_ptr<RSSurfaceRenderNode>& node)
{
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(node);
    registeredNodeIds_.push_back(node->GetId());
}

std::shared_ptr<RSSurfaceRenderNode> RSDrmUtilTest::CreateRecordedDrmNode(const Drawing::Matrix& layerMatrix,
    const Drawing::Matrix& prepareMatrix, const std::shared_ptr<RSScreenRenderNode>& screen)
{
    auto node = RSTestUtil::CreateSurfaceNode();
    if (node == nullptr) {
        return nullptr;
    }
    node->firstLevelNodeId_ = node->GetId();
    node->instanceRootNodeId_ = node->GetId();
    node->isOnTheTree_ = true;
    node->SetHwcGlobalPositionEnabled(true);
    node->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(layerMatrix, prepareMatrix);
    RegisterNode(node);
    RSDrmUtil::CollectDrmNodes(node);
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    return node;
}

std::shared_ptr<DrawableV2::RSScreenRenderNodeDrawable> RSDrmUtilTest::CreateScreenDrawable()
{
    static NodeId nodeId = GenerateNodeId();
    ScreenId screenId = GenerateScreenId();
    auto screenNode = std::make_shared<RSScreenRenderNode>(nodeId, screenId);
    auto screenDrawable = std::make_shared<DrawableV2::RSScreenRenderNodeDrawable>(std::move(screenNode));
    screenDrawable->renderParams_ = std::make_unique<RSScreenRenderParams>(screenId);
    return screenDrawable;
}

/**
 * Function: MarkBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkBlurIntersectWithDRM001, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode;
    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    RSDrmUtil::MarkBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    ASSERT_EQ(surfaceNode, nullptr);
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBCloneWallpaper";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    std::shared_ptr<RSScreenRenderNode> screenNode;
    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    ASSERT_EQ(screenNode, nullptr);
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM002, TestSize.Level1)
{
    DRMParam::AddBlackList("SCBCloneWallpaper");
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBCloneWallpaper";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 110);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM003, TestSize.Level1)
{
    DRMParam::AddBlackList("SCBCloneWallpaper");
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBCloneWallpaper";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM004, TestSize.Level1)
{
    DRMParam::AddBlackList("SCBCloneWallpaper");
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBCloneWallpaper";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM005, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBBannerNotification";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);
    drmNode->instanceRootNodeId_ = drmNode->GetId();
    Occlusion::Region region1({120, 50, 1000, 1500});
    drmNode->SetVisibleRegion(region1);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(drmNode);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(drmNode);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(drmNode->GetId());
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM006, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBSmartDock";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    surfaceNode->renderProperties_.SetBgBrightnessSaturation(1.5f);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);
    drmNode->instanceRootNodeId_ = drmNode->GetId();
    Occlusion::Region region1({120, 50, 1000, 1500});
    drmNode->SetVisibleRegion(region1);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(drmNode);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(drmNode);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(drmNode->GetId());
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM007, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBSmartDock";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);
    drmNode->instanceRootNodeId_ = drmNode->GetId();
    Occlusion::Region region1({120, 50, 1000, 1500});
    drmNode->SetVisibleRegion(region1);

    // let drm not intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(2, 2, 3, 3);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(drmNode);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(drmNode);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(drmNode->GetId());
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM008, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBBannerNotification";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);
    drmNode->instanceRootNodeId_ = drmNode->GetId();
    // let drm visibleRegion empty
    Occlusion::Region region1({0, 0, 0, 0});
    drmNode->SetVisibleRegion(region1);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(drmNode);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(drmNode);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(drmNode->GetId());
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: MarkAllBlurIntersectWithDRM
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, screenNode and drmNode
 *                  2. operation: MarkAllBlurIntersectWithDRM
 *                  3. result: surfaceNode drmNodes and screenNode are not nullptr
 */
HWTEST_F(RSDrmUtilTest, MarkAllBlurIntersectWithDRM009, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    surfaceConfig.name = "SCBBannerNotification";
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    Color color(10, 10, 10, 10);
    surfaceNode->renderProperties_.SetBackgroundBlurMaskColor(color);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    std::shared_ptr<RSSurfaceRenderNode> drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(drmNode, nullptr);
    drmNode->instanceRootNodeId_ = drmNode->GetId();
    Occlusion::Region region1({120, 50, 1000, 1500});
    drmNode->SetVisibleRegion(region1);

    // let drm intersect with blur
    surfaceNode->GetFilterRegionInfo().filterRegion_ = RectT(0, 0, 1, 1);
    drmNode->GetRenderProperties().GetBoundsGeometry()->absRect_ = RectT(0, 0, 1, 1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(drmNode);

    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(drmNode);
    screenNode->curMainAndLeashSurfaceNodes_.push_back(surfaceNode);

    std::vector<std::weak_ptr<RSSurfaceRenderNode>> drmNodes;
    drmNodes.push_back(drmNode);
    RSDrmUtil::MarkAllBlurIntersectWithDRM(surfaceNode, drmNodes, screenNode);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(1);
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(drmNode->GetId());
    ASSERT_FALSE(drmNodes.empty());
}

/**
 * Function: IsDRMNodesOnTheTree
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, set normal parameters
 *                  2. operation: IsDRMNodesOnTheTree
 *                  3. result: drmNodes is not OnTheTree
 */
HWTEST_F(RSDrmUtilTest, IsDRMNodesOnTheTree001, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->firstLevelNodeId_ = surfaceNode->GetId();
    surfaceNode->isOnTheTree_ = true;
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    RSDrmUtil::CollectDrmNodes(surfaceNode);
    EXPECT_TRUE(RSDrmUtil::IsDRMNodesOnTheTree());
    RSDrmUtil::ClearDrmNodes();
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * Function: IsDRMNodesOnTheTree
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, set abnormal parameters
 *                  2. operation: IsDRMNodesOnTheTree
 *                  3. result: drmNodes is not OnTheTree
 */
HWTEST_F(RSDrmUtilTest, IsDRMNodesOnTheTree002, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->firstLevelNodeId_ = surfaceNode->GetId();
    surfaceNode->isOnTheTree_ = true;
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    RSDrmUtil::CollectDrmNodes(surfaceNode);
    EXPECT_FALSE(RSDrmUtil::IsDRMNodesOnTheTree());
    RSDrmUtil::ClearDrmNodes();
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * Function: IsDRMNodesOnTheTree
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: CreateSurfaceNode, set abnormal parameters
 *                  2. operation: IsDRMNodesOnTheTree
 *                  3. result: drmNodes is not OnTheTree
 */
HWTEST_F(RSDrmUtilTest, IsDRMNodesOnTheTree003, TestSize.Level1)
{
    auto surfaceNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(surfaceNode, nullptr);
    surfaceNode->firstLevelNodeId_ = surfaceNode->GetId();
    surfaceNode->isOnTheTree_ = true;
    surfaceNode->instanceRootNodeId_ = surfaceNode->GetId();
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().RegisterRenderNode(surfaceNode);
    RSDrmUtil::CollectDrmNodes(surfaceNode);
    surfaceNode->isOnTheTree_ = false;
    EXPECT_FALSE(RSDrmUtil::IsDRMNodesOnTheTree());
    RSDrmUtil::ClearDrmNodes();
    RSMainThread::Instance()->GetContext().GetMutableNodeMap().UnregisterRenderNode(surfaceNode->GetId());
}

/**
 * Function: PreAllocProtectedFrameBuffers
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode has no ancestor screen node
 *                  2. operation: PreAllocProtectedFrameBuffers
 *                  3. result: function returns without crash
 */
HWTEST_F(RSDrmUtilTest, PreAllocProtectedFrameBuffers002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceBuffer> buffer = nullptr;
    std::shared_ptr<RSComposerClientManager> clientManager = nullptr;
    RSDrmUtil::PreAllocProtectedFrameBuffers(surfaceNode, buffer, clientManager);
}

/**
 * Function: PreAllocProtectedFrameBuffers
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode has screen node, clientManager is nullptr
 *                  2. operation: PreAllocProtectedFrameBuffers
 *                  3. result: AddScreenHasProtectedLayerSet is called
 */
HWTEST_F(RSDrmUtilTest, PreAllocProtectedFrameBuffers003, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    
    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    ASSERT_NE(screenNode, nullptr);
    
    surfaceNode->ancestorScreenNode_ = screenNode;
    sptr<SurfaceBuffer> buffer = nullptr;
    std::shared_ptr<RSComposerClientManager> clientManager = nullptr;
    RSDrmUtil::PreAllocProtectedFrameBuffers(surfaceNode, buffer, clientManager);
}

/**
 * Function: PreAllocProtectedFrameBuffers
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode has screen node, clientManager is valid
 *                  2. operation: PreAllocProtectedFrameBuffers
 *                  3. result: AddScreenHasProtectedLayerSet and clientManager->PreAllocProtectedFrameBuffers are called
 */
HWTEST_F(RSDrmUtilTest, PreAllocProtectedFrameBuffers004, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    
    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    ASSERT_NE(screenNode, nullptr);
    
    surfaceNode->ancestorScreenNode_ = screenNode;
    sptr<SurfaceBuffer> buffer = nullptr;
    auto clientManager = std::make_shared<RSComposerClientManager>();
    RSDrmUtil::PreAllocProtectedFrameBuffers(surfaceNode, buffer, clientManager);
}

/**
 * Function: PreAllocProtectedFrameBuffers
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode has screen node, buffer is valid, clientManager is valid
 *                  2. operation: PreAllocProtectedFrameBuffers
 *                  3. result: AddScreenHasProtectedLayerSet and clientManager->PreAllocProtectedFrameBuffers are called
 */
HWTEST_F(RSDrmUtilTest, PreAllocProtectedFrameBuffers005, TestSize.Level1)
{
    auto node = RSTestUtil::CreateSurfaceNodeWithBuffer();
    
    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    ASSERT_NE(screenNode, nullptr);
    
    node->ancestorScreenNode_ = screenNode;

    auto clientManager = std::make_shared<RSComposerClientManager>();
    RSDrmUtil::PreAllocProtectedFrameBuffers(node, node->GetRSSurfaceHandler()->GetBuffer(), clientManager);
}

/**
 * Function: DealWithDRMNodes
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode, buffer, clientManager are valid
 *                  2. operation: DealWithDRMNodes
 *                  3. result: CollectDrmNodes and PreAllocProtectedFrameBuffers are called
 */
HWTEST_F(RSDrmUtilTest, DealWithDRMNodes001, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    
    sptr<SurfaceBuffer> buffer = nullptr;
    auto clientManager = std::make_shared<RSComposerClientManager>();
    RSDrmUtil::DealWithDRMNodes(surfaceNode, buffer, clientManager);
    RSDrmUtil::ClearDrmNodes();
}

/**
 * Function: DealWithDRMNodes
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: surfaceNode has screen node, buffer, clientManager are valid
 *                  2. operation: DealWithDRMNodes
 *                  3. result: CollectDrmNodes and PreAllocProtectedFrameBuffers are called
 */
HWTEST_F(RSDrmUtilTest, DealWithDRMNodes002, TestSize.Level1)
{
    RSSurfaceRenderNodeConfig surfaceConfig;
    surfaceConfig.id = 1;
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(surfaceConfig);
    ASSERT_NE(surfaceNode, nullptr);
    
    NodeId id = 0;
    ScreenId screenId = 0;
    auto rsContext = std::make_shared<RSContext>();
    auto screenNode = std::make_shared<RSScreenRenderNode>(id, screenId, rsContext);
    ASSERT_NE(screenNode, nullptr);
    
    surfaceNode->ancestorScreenNode_ = screenNode;
    
    sptr<SurfaceBuffer> buffer = nullptr;
    auto clientManager = std::make_shared<RSComposerClientManager>();
    RSDrmUtil::DealWithDRMNodes(surfaceNode, buffer, clientManager);
    RSDrmUtil::ClearDrmNodes();
}

/**
 * Function: HasDRMInVirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: ancestorDrawable is nullptr
 *                  2. operation: HasDRMInVirtualScreen
 *                  3. result: return false
 */
HWTEST_F(RSDrmUtilTest, HasDRMInVirtualScreen001, TestSize.Level2)
{
    RSSurfaceRenderParams surfaceParams(GenerateNodeId());
    surfaceParams.ancestorScreenDrawable_.reset();

    Drawing::Canvas canvas(DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT);
    RSPaintFilterCanvas filterCanvas(&canvas);

    auto result = RSDrmUtil::HasDRMInVirtualScreen(filterCanvas, surfaceParams);
    ASSERT_FALSE(result);
}

/**
 * Function: HasDRMInVirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: params is nullptr
 *                  2. operation: HasDRMInVirtualScreen
 *                  3. result: return false
 */
HWTEST_F(RSDrmUtilTest, HasDRMInVirtualScreen002, TestSize.Level2)
{
    auto screenDrawable = CreateScreenDrawable();
    ASSERT_NE(screenDrawable, nullptr);
    screenDrawable->renderParams_ = nullptr;

    RSSurfaceRenderParams surfaceParams(GenerateNodeId());
    surfaceParams.ancestorScreenDrawable_ = screenDrawable;

    Drawing::Canvas canvas(DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT);
    RSPaintFilterCanvas filterCanvas(&canvas);

    auto result = RSDrmUtil::HasDRMInVirtualScreen(filterCanvas, surfaceParams);
    ASSERT_FALSE(result);
}

/**
 * Function: HasDRMInVirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: screen is not virtual
 *                  2. operation: HasDRMInVirtualScreen
 *                  3. result: return false
 */
HWTEST_F(RSDrmUtilTest, HasDRMInVirtualScreen003, TestSize.Level2)
{
    auto screenDrawable = CreateScreenDrawable();
    ASSERT_NE(screenDrawable, nullptr);

    RSSurfaceRenderParams surfaceParams(GenerateNodeId());
    surfaceParams.ancestorScreenDrawable_ = screenDrawable;

    Drawing::Canvas canvas(DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT);
    RSPaintFilterCanvas filterCanvas(&canvas);

    auto result = RSDrmUtil::HasDRMInVirtualScreen(filterCanvas, surfaceParams);
    ASSERT_FALSE(result);
}

/**
 * Function: HasDRMInVirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: no protected layer
 *                  2. operation: HasDRMInVirtualScreen
 *                  3. result: return false
 */
HWTEST_F(RSDrmUtilTest, HasDRMInVirtualScreen004, TestSize.Level2)
{
    auto screenDrawable = CreateScreenDrawable();
    ASSERT_NE(screenDrawable, nullptr);

    auto screenParams = static_cast<RSScreenRenderParams*>(screenDrawable->renderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    screenParams->screenProperty_.Set(ScreenPropertyType::IS_VIRTUAL,
        sptr<ScreenPropertyBase>(new ScreenProperty<bool>(true)));

    RSSurfaceRenderParams surfaceParams(GenerateNodeId());
    surfaceParams.ancestorScreenDrawable_ = screenDrawable;

    Drawing::Canvas canvas(DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT);
    RSPaintFilterCanvas filterCanvas(&canvas);

    auto result = RSDrmUtil::HasDRMInVirtualScreen(filterCanvas, surfaceParams);
    ASSERT_FALSE(result);
}

/**
 * Function: HasDRMInVirtualScreen
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: virtual screen with protected layer
 *                  2. operation: HasDRMInVirtualScreen
 *                  3. result: return true
 */
HWTEST_F(RSDrmUtilTest, HasDRMInVirtualScreen005, TestSize.Level2)
{
    auto screenDrawable = CreateScreenDrawable();
    ASSERT_NE(screenDrawable, nullptr);

    auto screenParams = static_cast<RSScreenRenderParams*>(screenDrawable->renderParams_.get());
    ASSERT_NE(screenParams, nullptr);
    screenParams->screenProperty_.Set(ScreenPropertyType::IS_VIRTUAL,
        sptr<ScreenPropertyBase>(new ScreenProperty<bool>(true)));

    RSSurfaceRenderParams surfaceParams(GenerateNodeId());
    surfaceParams.ancestorScreenDrawable_ = screenDrawable;
    surfaceParams.specialLayerManager_.Set(SpecialLayerType::PROTECTED, true);

    Drawing::Canvas canvas(DEFAULT_CANVAS_WIDTH, DEFAULT_CANVAS_HEIGHT);
    RSPaintFilterCanvas filterCanvas(&canvas);

    auto result = RSDrmUtil::HasDRMInVirtualScreen(filterCanvas, surfaceParams);
    ASSERT_TRUE(result);
}

/**
 * Function: UpdateDrmCrossNodeConversion
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: drm node on the tree collected under the first level node of the cross node
 *                  2. operation: UpdateDrmCrossNodeConversion
 *                  3. result: the conversion is recorded on the drm node and on its staging params
 */
HWTEST_F(RSDrmUtilTest, UpdateDrmCrossNodeConversion001, TestSize.Level1)
{
    auto crossNode = RSTestUtil::CreateSurfaceNode();
    auto drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(crossNode, nullptr);
    ASSERT_NE(drmNode, nullptr);
    crossNode->firstLevelNodeId_ = crossNode->GetId();
    crossNode->isOnTheTree_ = true;
    crossNode->instanceRootNodeId_ = crossNode->GetId();
    drmNode->firstLevelNodeId_ = crossNode->GetId();
    drmNode->isOnTheTree_ = true;
    RegisterNode(crossNode);
    // the collected node needs a context too, which is only assigned on register
    RegisterNode(drmNode);
    drmNode->stagingRenderParams_ = std::make_unique<RSSurfaceRenderParams>(drmNode->GetId());
    RSDrmUtil::ClearDrmNodes();
    RSDrmUtil::CollectDrmNodes(drmNode);

    const NodeId screenNodeId = GenerateNodeId();
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    RSDrmUtil::UpdateDrmCrossNodeConversion(*crossNode, screenNodeId, conversion);

    const auto& nodeMatrices = drmNode->GetCrossNodeLayerConversionMatrices();
    auto nodeIt = nodeMatrices.find(screenNodeId);
    ASSERT_NE(nodeIt, nodeMatrices.end());
    EXPECT_TRUE(nodeIt->second == conversion);
    auto drmParams = static_cast<RSSurfaceRenderParams*>(drmNode->GetStagingRenderParams().get());
    ASSERT_NE(drmParams, nullptr);
    const auto& paramsMatrices = drmParams->GetCrossNodeLayerConversionMatrices();
    auto paramsIt = paramsMatrices.find(screenNodeId);
    ASSERT_NE(paramsIt, paramsMatrices.end());
    EXPECT_TRUE(paramsIt->second == conversion);
    RSDrmUtil::ClearDrmNodes();
}

/**
 * Function: UpdateDrmCrossNodeConversion
 * Type: Function
 * Rank: Important(2)
 * EnvCondition: N/A
 * CaseDescription: 1. preSetup: drm node collected under another first level node, or off the tree
 *                  2. operation: UpdateDrmCrossNodeConversion
 *                  3. result: the drm node is left unchanged
 */
HWTEST_F(RSDrmUtilTest, UpdateDrmCrossNodeConversion002, TestSize.Level1)
{
    auto crossNode = RSTestUtil::CreateSurfaceNode();
    auto otherNode = RSTestUtil::CreateSurfaceNode();
    auto drmNode = RSTestUtil::CreateSurfaceNode();
    auto offTreeDrmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(crossNode, nullptr);
    ASSERT_NE(otherNode, nullptr);
    ASSERT_NE(drmNode, nullptr);
    ASSERT_NE(offTreeDrmNode, nullptr);
    crossNode->firstLevelNodeId_ = crossNode->GetId();
    crossNode->isOnTheTree_ = true;
    crossNode->instanceRootNodeId_ = crossNode->GetId();
    otherNode->firstLevelNodeId_ = otherNode->GetId();
    otherNode->isOnTheTree_ = true;
    otherNode->instanceRootNodeId_ = otherNode->GetId();
    drmNode->firstLevelNodeId_ = otherNode->GetId();
    drmNode->isOnTheTree_ = true;
    offTreeDrmNode->firstLevelNodeId_ = crossNode->GetId();
    offTreeDrmNode->isOnTheTree_ = false;
    RegisterNode(crossNode);
    RegisterNode(otherNode);
    RegisterNode(drmNode);
    RegisterNode(offTreeDrmNode);
    RSDrmUtil::ClearDrmNodes();
    RSDrmUtil::CollectDrmNodes(drmNode);
    RSDrmUtil::CollectDrmNodes(offTreeDrmNode);

    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    RSDrmUtil::UpdateDrmCrossNodeConversion(*crossNode, GenerateNodeId(), conversion);

    EXPECT_TRUE(drmNode->GetCrossNodeLayerConversionMatrices().empty());
    EXPECT_TRUE(offTreeDrmNode->GetCrossNodeLayerConversionMatrices().empty());
    RSDrmUtil::ClearDrmNodes();
}

/**
 * @tc.name: CalcCrossNodeLayerConversion001
 * @tc.desc: Test no conversion is calculated for a cross node without drm node
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CalcCrossNodeLayerConversion001, TestSize.Level1)
{
    auto crossNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(crossNode, nullptr);
    crossNode->firstLevelNodeId_ = crossNode->GetId();
    auto screenNode = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    RSDrmUtil::ClearDrmNodes();
    Drawing::Matrix conversion;
    EXPECT_FALSE(RSDrmUtil::CalcCrossNodeLayerConversion(*crossNode, *crossNode, *screenNode, conversion));
}

/**
 * @tc.name: CalcCrossNodeLayerConversion002
 * @tc.desc: Test the conversion is calculated for a cross node with drm node
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CalcCrossNodeLayerConversion002, TestSize.Level1)
{
    auto crossNode = RSTestUtil::CreateSurfaceNode();
    auto drmNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(crossNode, nullptr);
    ASSERT_NE(drmNode, nullptr);
    crossNode->firstLevelNodeId_ = crossNode->GetId();
    crossNode->isOnTheTree_ = true;
    crossNode->instanceRootNodeId_ = crossNode->GetId();
    auto screenNode = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    RegisterNode(crossNode);
    RSDrmUtil::ClearDrmNodes();
    RSDrmUtil::CollectDrmNodes(crossNode);
    // without parents both frames are the frame of the node itself, so the conversion is identity
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    EXPECT_TRUE(RSDrmUtil::CalcCrossNodeLayerConversion(*crossNode, *crossNode, *screenNode, conversion));
    EXPECT_TRUE(conversion.IsIdentity());
    RSDrmUtil::ClearDrmNodes();
}

/**
 * @tc.name: ConvertCrossNodeLayerInfo001
 * @tc.desc: Test the layer info is left unchanged when no conversion is recorded for the screen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfo001, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    const NodeId screenNodeId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(GenerateNodeId(), conversion);
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 3300, 10, 100, 50 };
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenNodeId, layerInfo));
    EXPECT_EQ(layerInfo.dstRect.x, 3300);
    EXPECT_EQ(layerInfo.dstRect.y, 10);
    EXPECT_TRUE(layerInfo.matrix.IsIdentity());
}

/**
 * @tc.name: ConvertCrossNodeLayerInfo002
 * @tc.desc: Test the dst rect and the matrix are converted with the conversion recorded for the screen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfo002, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    const NodeId screenNodeId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(screenNodeId, conversion);
    const NodeId preparedScreenId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(preparedScreenId, Drawing::Matrix());
    params.SetLayerDstDisplay(preparedScreenId);
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 3300, 10, 100, 50 };
    EXPECT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenNodeId, layerInfo));
    EXPECT_EQ(layerInfo.dstRect.x, 60);
    EXPECT_EQ(layerInfo.dstRect.y, 10);
    EXPECT_EQ(layerInfo.dstRect.w, 100);
    EXPECT_EQ(layerInfo.dstRect.h, 50);
    EXPECT_FLOAT_EQ(layerInfo.matrix.Get(Drawing::Matrix::Index::TRANS_X), -CROSS_SCREEN_OFFSET_X);
}

/**
 * @tc.name: ConvertCrossNodeLayerInfo003
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfo003, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    const NodeId screenNodeId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(screenNodeId, conversion);
    params.SetLayerDstDisplay(screenNodeId);
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 60, 10, 100, 50 };
    EXPECT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenNodeId, layerInfo));
    EXPECT_EQ(layerInfo.dstRect.x, 60);
    EXPECT_EQ(layerInfo.dstRect.y, 10);
    EXPECT_FLOAT_EQ(layerInfo.matrix.Get(Drawing::Matrix::Index::TRANS_X), -CROSS_SCREEN_OFFSET_X);
}

/**
 * @tc.name: ConvertCrossNodeLayerInfo004
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfo004, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    const NodeId screenNodeId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(screenNodeId, conversion);
    params.SetLayerDstDisplay(GenerateNodeId());
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 3300, 10, 100, 50 };
    const auto originalDst = layerInfo.dstRect;
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenNodeId, layerInfo));
    ExpectDrmRect(layerInfo.dstRect, originalDst);
    EXPECT_TRUE(layerInfo.matrix.IsIdentity());
}

/**
 * @tc.name: ConvertCrossNodeLayerInfo005
 * @tc.desc: Test a dst rect built on another display composing the clone is moved back with that conversion first
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfo005, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    const NodeId screenNodeId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(screenNodeId, conversion);
    Drawing::Matrix otherConversion;
    otherConversion.Translate(0, -CROSS_SCREEN_OFFSET_Y);
    const NodeId otherDisplayId = GenerateNodeId();
    params.SetCrossNodeLayerConversionMatrix(otherDisplayId, otherConversion);
    params.SetLayerDstDisplay(otherDisplayId);
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 3300, 10, 100, 50 };
    EXPECT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenNodeId, layerInfo));
    EXPECT_EQ(layerInfo.dstRect.x, 60);
    EXPECT_EQ(layerInfo.dstRect.y, CROSS_SCREEN_OFFSET_Y + 10);
    EXPECT_EQ(layerInfo.dstRect.w, 100);
    EXPECT_EQ(layerInfo.dstRect.h, 50);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoTranslation, TestSize.Level1)
{
    const NodeId preparedId = GenerateNodeId();
    const NodeId targetId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.PostTranslate(CONVERSION_TRANSLATE_X, CONVERSION_TRANSLATE_Y);
    params.SetLayerDstDisplay(preparedId);
    params.SetCrossNodeLayerConversionMatrix(preparedId, Drawing::Matrix());
    params.SetCrossNodeLayerConversionMatrix(targetId, conversion);
    RSLayerInfo layer;
    layer.dstRect = CONVERSION_TEST_DST;
    ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    const GraphicIRect expectedDst = { 110, 70, 30, 40 };
    ExpectDrmRect(layer.dstRect, expectedDst);
    EXPECT_FLOAT_EQ(layer.matrix.Get(Drawing::Matrix::TRANS_X), CONVERSION_TRANSLATE_X);
    EXPECT_FLOAT_EQ(layer.matrix.Get(Drawing::Matrix::TRANS_Y), CONVERSION_TRANSLATE_Y);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoRotationAndFlip, TestSize.Level1)
{
    constexpr float panelHeight = 2400.0f;
    const GraphicIRect localDst = { 100, 200, 300, 400 };
    const GraphicIRect expectedDst = { 1800, 100, 400, 300 };
    const NodeId preparedId = GenerateNodeId();
    const NodeId targetId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.PreRotate(RS_ROTATION_90);
    conversion.PreTranslate(0, -panelHeight);
    params.SetLayerDstDisplay(preparedId);
    params.SetCrossNodeLayerConversionMatrix(preparedId, Drawing::Matrix());
    params.SetCrossNodeLayerConversionMatrix(targetId, conversion);
    for (const auto flip : { GraphicTransformType::GRAPHIC_ROTATE_NONE,
        GraphicTransformType::GRAPHIC_FLIP_H, GraphicTransformType::GRAPHIC_FLIP_V }) {
        RSLayerInfo layer;
        layer.dstRect = localDst;
        layer.transformType = flip;
        ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
        ExpectDrmRect(layer.dstRect, expectedDst);
        EXPECT_TRUE(layer.matrix == conversion);
        const auto rotation = RSBaseRenderUtil::GetRotateTransform(layer.transformType);
        EXPECT_NE(rotation, GraphicTransformType::GRAPHIC_ROTATE_NONE);
        if (flip == GraphicTransformType::GRAPHIC_ROTATE_NONE) {
            EXPECT_EQ(layer.transformType, rotation);
        } else {
            EXPECT_EQ(RSBaseRenderUtil::GetFlipTransform(layer.transformType), flip);
        }
    }
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoIdentityRotation, TestSize.Level1)
{
    const NodeId screenId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    params.SetLayerDstDisplay(screenId);
    params.SetCrossNodeLayerConversionMatrix(screenId, Drawing::Matrix());
    RSLayerInfo layer;
    layer.dstRect = CONVERSION_TEST_DST;
    layer.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
    ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenId, layer));
    ExpectDrmRect(layer.dstRect, CONVERSION_TEST_DST);
    EXPECT_TRUE(layer.matrix.IsIdentity());
    EXPECT_EQ(layer.transformType, GraphicTransformType::GRAPHIC_ROTATE_NONE);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoSameDisplay, TestSize.Level1)
{
    const NodeId screenId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix conversion;
    conversion.PostTranslate(CONVERSION_TRANSLATE_X, CONVERSION_TRANSLATE_Y);
    params.SetLayerDstDisplay(screenId);
    params.SetCrossNodeLayerConversionMatrix(screenId, conversion);
    RSLayerInfo layer;
    layer.dstRect = CONVERSION_TEST_DST;
    ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenId, layer));
    ExpectDrmRect(layer.dstRect, CONVERSION_TEST_DST);
    EXPECT_FLOAT_EQ(layer.matrix.Get(Drawing::Matrix::TRANS_X), CONVERSION_TRANSLATE_X);
    EXPECT_FLOAT_EQ(layer.matrix.Get(Drawing::Matrix::TRANS_Y), CONVERSION_TRANSLATE_Y);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoRoundsOnce, TestSize.Level1)
{
    const Drawing::Point preparedOffset(0.25f, 0.25f);
    const Drawing::Point targetOffset(1.25f, -1.75f);
    const GraphicIRect expectedDst = { 11, 18, 30, 40 };
    const NodeId preparedId = GenerateNodeId();
    const NodeId targetId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    Drawing::Matrix prepared;
    prepared.Translate(preparedOffset.GetX(), preparedOffset.GetY());
    Drawing::Matrix target;
    target.Translate(targetOffset.GetX(), targetOffset.GetY());
    params.SetLayerDstDisplay(preparedId);
    params.SetCrossNodeLayerConversionMatrix(preparedId, prepared);
    params.SetCrossNodeLayerConversionMatrix(targetId, target);
    RSLayerInfo layer;
    layer.dstRect = CONVERSION_TEST_DST;
    ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmRect(layer.dstRect, expectedDst);
    EXPECT_TRUE(layer.matrix == target);
}

/**
 * @tc.name: RecordDstRectDisplay001
 * @tc.desc: Test the dst rect display is recorded for a drm node only, and is reset when there is none
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, RecordDstRectDisplay001, TestSize.Level1)
{
    auto crossNode = RSTestUtil::CreateSurfaceNode();
    auto drmNode = RSTestUtil::CreateSurfaceNode();
    auto otherNode = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(crossNode, nullptr);
    ASSERT_NE(drmNode, nullptr);
    ASSERT_NE(otherNode, nullptr);
    crossNode->firstLevelNodeId_ = crossNode->GetId();
    crossNode->isOnTheTree_ = true;
    crossNode->instanceRootNodeId_ = crossNode->GetId();
    drmNode->firstLevelNodeId_ = crossNode->GetId();
    otherNode->firstLevelNodeId_ = crossNode->GetId();
    auto screenNode = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    RegisterNode(crossNode);
    // register before enabling, as OnRegister rebuilds the staging params; the collected node needs a context
    RegisterNode(drmNode);
    drmNode->SetHwcGlobalPositionEnabled(true);
    otherNode->SetHwcGlobalPositionEnabled(true);
    RSDrmUtil::ClearDrmNodes();
    RSDrmUtil::CollectDrmNodes(drmNode);

    RSDrmUtil::RecordDstRectDisplay(*drmNode, screenNode);
    EXPECT_EQ(drmNode->GetDstRectDisplayNodeId(), screenNode->GetId());
    // a node that is not a drm node records no display, so it is never treated as a converted layer
    RSDrmUtil::RecordDstRectDisplay(*otherNode, screenNode);
    EXPECT_EQ(otherNode->GetDstRectDisplayNodeId(), INVALID_NODEID);
    // the record does not outlive the composition on another display
    RSDrmUtil::RecordDstRectDisplay(*drmNode, nullptr);
    EXPECT_EQ(drmNode->GetDstRectDisplayNodeId(), INVALID_NODEID);
    RSDrmUtil::ClearDrmNodes();
}

/**
 * @tc.name: CropCrossNodeLayerInfo001
 * @tc.desc: Test the source rect is cropped by the same proportion as the destination rect
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfo001, TestSize.Level1)
{
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 0, 0, 400, 200 };
    layerInfo.srcRect = { 0, 0, 800, 400 };
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(0, 0, 400, 200), Drawing::Rect(0, 0, 300, 1000), layerInfo);
    EXPECT_EQ(layerInfo.dstRect.x, 0);
    EXPECT_EQ(layerInfo.dstRect.y, 0);
    EXPECT_EQ(layerInfo.dstRect.w, 300);
    EXPECT_EQ(layerInfo.dstRect.h, 200);
    EXPECT_EQ(layerInfo.srcRect.x, 0);
    EXPECT_EQ(layerInfo.srcRect.y, 0);
    EXPECT_EQ(layerInfo.srcRect.w, 600);
    EXPECT_EQ(layerInfo.srcRect.h, 400);
}

/**
 * @tc.name: CropCrossNodeLayerInfo002
 * @tc.desc: Test the source rect crop follows the rotation of the layer
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfo002, TestSize.Level1)
{
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 0, 0, 400, 200 };
    layerInfo.srcRect = { 0, 0, 800, 400 };
    layerInfo.transformType = GraphicTransformType::GRAPHIC_ROTATE_90;
    // the bottom quarter of the destination rect is out of the screen, it maps to the right quarter of the source
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(0, 0, 400, 200), Drawing::Rect(0, 0, 1000, 150), layerInfo);
    EXPECT_EQ(layerInfo.dstRect.x, 0);
    EXPECT_EQ(layerInfo.dstRect.y, 0);
    EXPECT_EQ(layerInfo.dstRect.w, 400);
    EXPECT_EQ(layerInfo.dstRect.h, 150);
    EXPECT_EQ(layerInfo.srcRect.x, 0);
    EXPECT_EQ(layerInfo.srcRect.y, 0);
    EXPECT_EQ(layerInfo.srcRect.w, 600);
    EXPECT_EQ(layerInfo.srcRect.h, 400);
}

/**
 * @tc.name: CropCrossNodeLayerInfo003
 * @tc.desc: Test the source rect crop follows the opposite rotation of the layer
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfo003, TestSize.Level1)
{
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 0, 0, 400, 200 };
    layerInfo.srcRect = { 0, 0, 800, 400 };
    layerInfo.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
    // the layer matrix [0 1; -1 0] puts the left edge of the source at the bottom of the destination rect, so the
    // cropped bottom quarter maps to the left quarter of the source, as on a screen rotated by 90 degrees
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(0, 0, 400, 200), Drawing::Rect(0, 0, 1000, 150), layerInfo);
    EXPECT_EQ(layerInfo.srcRect.x, 200);
    EXPECT_EQ(layerInfo.srcRect.y, 0);
    EXPECT_EQ(layerInfo.srcRect.w, 600);
    EXPECT_EQ(layerInfo.srcRect.h, 400);
}

/**
 * @tc.name: CropCrossNodeLayerInfo004
 * @tc.desc: Test the layer info keeps unchanged when the destination rect is fully inside the screen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfo004, TestSize.Level1)
{
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 0, 0, 400, 200 };
    layerInfo.srcRect = { 10, 20, 800, 400 };
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(0, 0, 400, 200), Drawing::Rect(0, 0, 1000, 1000), layerInfo);
    EXPECT_EQ(layerInfo.dstRect.x, 0);
    EXPECT_EQ(layerInfo.dstRect.y, 0);
    EXPECT_EQ(layerInfo.dstRect.w, 400);
    EXPECT_EQ(layerInfo.dstRect.h, 200);
    EXPECT_EQ(layerInfo.srcRect.x, 10);
    EXPECT_EQ(layerInfo.srcRect.y, 20);
    EXPECT_EQ(layerInfo.srcRect.w, 800);
    EXPECT_EQ(layerInfo.srcRect.h, 400);
}

/**
 * @tc.name: CropCrossNodeLayerInfo005
 * @tc.desc: Test the layer info keeps unchanged when the destination rect is out of the screen
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfo005, TestSize.Level1)
{
    RSLayerInfo layerInfo;
    layerInfo.dstRect = { 500, 0, 400, 200 };
    layerInfo.srcRect = { 0, 0, 800, 400 };
    RSDrmUtil::CropCrossNodeLayerInfo(Drawing::Rect(500, 0, 900, 200), Drawing::Rect(0, 0, 400, 200), layerInfo);
    EXPECT_EQ(layerInfo.dstRect.x, 500);
    EXPECT_EQ(layerInfo.dstRect.w, 400);
    EXPECT_EQ(layerInfo.srcRect.x, 0);
    EXPECT_EQ(layerInfo.srcRect.w, 800);
    EXPECT_EQ(layerInfo.srcRect.h, 400);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoInvalidRecord, TestSize.Level1)
{
    RSSurfaceRenderParams params(GenerateNodeId());
    const NodeId targetId = GenerateNodeId();
    const NodeId preparedId = GenerateNodeId();
    Drawing::Matrix conversion;
    conversion.Translate(-CROSS_SCREEN_OFFSET_X, 0);
    params.SetCrossNodeLayerConversionMatrix(targetId, conversion);
    RSLayerInfo layer;
    layer.dstRect = DRM_DRAG_SAMPLES[0].localDst;
    layer.srcRect = DRM_VIDEO_SRC;
    layer.matrix = MakeDrmLayerMatrix(1, 1);
    layer.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
    const auto original = layer;
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmLayerGeometry(layer, original);
    params.SetLayerDstDisplay(preparedId);
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmLayerGeometry(layer, original);
    Drawing::Matrix singular;
    singular.Scale(0, 1, 0, 0);
    params.SetCrossNodeLayerConversionMatrix(preparedId, singular);
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmLayerGeometry(layer, original);
    params.SetCrossNodeLayerConversionMatrix(preparedId, Drawing::Matrix());
    params.SetCrossNodeLayerConversionMatrix(targetId, singular);
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmLayerGeometry(layer, original);
    params.crossNodeLayerConversionMatrices_.erase(targetId);
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, targetId, layer));
    ExpectDrmLayerGeometry(layer, original);
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoInvalidSameDisplay, TestSize.Level1)
{
    const NodeId screenId = GenerateNodeId();
    RSSurfaceRenderParams params(GenerateNodeId());
    params.SetLayerDstDisplay(screenId);
    RSLayerInfo layer;
    layer.dstRect = CONVERSION_TEST_DST;
    layer.srcRect = DRM_VIDEO_SRC;
    layer.matrix = MakeDrmLayerMatrix(1, 1);
    layer.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
    const auto original = layer;
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenId, layer));
    ExpectDrmLayerGeometry(layer, original);
    Drawing::Matrix singular;
    singular.Scale(0, 1, 0, 0);
    params.SetCrossNodeLayerConversionMatrix(screenId, singular);
    EXPECT_FALSE(RSDrmUtil::ConvertCrossNodeLayerInfo(params, screenId, layer));
    ExpectDrmLayerGeometry(layer, original);
}

HWTEST_F(RSDrmUtilTest, PrepareKeepsLocalDst, TestSize.Level1)
{
    auto visitor = std::make_shared<RSUniRenderVisitor>();
    ASSERT_NE(visitor->hwcVisitor_, nullptr);
    for (const auto& sample : DRM_DRAG_SAMPLES) {
        auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
        RSScreenProperty property;
        property.Set<ScreenPropertyType::OFFSET>({ sample.offsetX, sample.offsetY });
        screen->SetScreenProperty(property);
        visitor->curScreenNode_ = screen;
        const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
        auto node = CreateRecordedDrmNode(raw, MakeDrmLayerMatrix(sample.prepareX, sample.prepareY), screen);
        ASSERT_NE(node, nullptr);
        node->SetHwcCrossNode(true);
        const RectI localDst(sample.localDst.x, sample.localDst.y, sample.localDst.w, sample.localDst.h);
        visitor->hwcVisitor_->UpdateDstRect(*node, localDst, localDst);
        visitor->hwcVisitor_->UpdateDstRect(*node, localDst, localDst);
        EXPECT_EQ(node->GetDstRect(), localDst);
        EXPECT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
        node->SetHwcGlobalPositionEnabled(false);
        visitor->hwcVisitor_->UpdateDstRect(*node, localDst, localDst);
        EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
    }
}

HWTEST_F(RSDrmUtilTest, ConvertCrossNodeLayerInfoDeviceSamples, TestSize.Level1)
{
    for (const auto& sample : DRM_DRAG_SAMPLES) {
        SCOPED_TRACE(sample.offsetX);
        auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
        const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
        auto node = CreateRecordedDrmNode(raw, MakeDrmLayerMatrix(sample.prepareX, sample.prepareY), screen);
        ASSERT_NE(node, nullptr);
        auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
        ASSERT_NE(params, nullptr);
        ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
        params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
        Drawing::Matrix target;
        target.Translate(sample.targetX, sample.targetY);
        Drawing::Matrix conversion;
        ASSERT_TRUE(raw.Invert(conversion));
        conversion.PostConcat(target);
        const NodeId targetId = GenerateNodeId();
        RSDrmUtil::UpdateDrmCrossNodeConversion(*node, targetId, conversion);
        RSLayerInfo layer;
        layer.matrix = raw;
        layer.dstRect = sample.localDst;
        layer.srcRect = DRM_VIDEO_SRC;
        layer.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
        params->SetLayerInfo(layer);
        ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, targetId, layer));
        ExpectDrmRect(layer.dstRect, sample.targetDst);
        EXPECT_TRUE(layer.matrix == target);
        EXPECT_EQ(layer.transformType, GraphicTransformType::GRAPHIC_ROTATE_NONE);
        CropDrmLayer(DRM_SECONDARY_SCREEN, layer);
        ExpectDrmRect(layer.dstRect, sample.croppedDst);
        ExpectDrmRect(layer.srcRect, sample.croppedSrc);
        ExpectDrmRect(params->GetLayerInfo().dstRect, sample.localDst);
        EXPECT_TRUE(params->GetLayerInfo().matrix == raw);
    }
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayPrimaryWithoutClone, TestSize.Level1)
{
    for (const auto& sample : DRM_DRAG_SAMPLES) {
        auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
        const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
        const auto prepare = MakeDrmLayerMatrix(sample.prepareX, sample.prepareY);
        auto node = CreateRecordedDrmNode(raw, prepare, screen);
        ASSERT_NE(node, nullptr);
        auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
        ASSERT_NE(params, nullptr);
        params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
        RSLayerInfo layer;
        layer.matrix = raw;
        layer.dstRect = sample.localDst;
        layer.srcRect = DRM_VIDEO_SRC;
        ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, screen->GetId(), layer));
        EXPECT_TRUE(layer.matrix == prepare);
        ExpectDrmRect(layer.dstRect, sample.localDst);
        EXPECT_EQ(layer.transformType, GraphicTransformType::GRAPHIC_ROTATE_270);
    }
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayPrepareOrder, TestSize.Level1)
{
    const auto& sample = DRM_DRAG_SAMPLES[1];
    auto primary = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto secondary = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
    const auto primaryMatrix = MakeDrmLayerMatrix(sample.prepareX, sample.prepareY);
    Drawing::Matrix secondaryMatrix;
    secondaryMatrix.Translate(sample.targetX, sample.targetY);
    auto node = CreateRecordedDrmNode(raw, primaryMatrix, primary);
    ASSERT_NE(node, nullptr);
    auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
    ASSERT_NE(params, nullptr);
    for (const bool preparePrimary : { false, true }) {
        auto screen = preparePrimary ? primary : secondary;
        node->ClearCrossNodeLayerConversionMatrices();
        params->crossNodeLayerConversionMatrices_.clear();
        node->GetMutableRenderProperties().GetBoundsGeometry()->SetAbsMatrix(
            preparePrimary ? primaryMatrix : secondaryMatrix);
        RSDrmUtil::RecordDstRectDisplay(*node, screen);
        Drawing::Matrix skippedConversion;
        ASSERT_TRUE(raw.Invert(skippedConversion));
        skippedConversion.PostConcat(preparePrimary ? secondaryMatrix : primaryMatrix);
        RSDrmUtil::UpdateDrmCrossNodeConversion(*node, (preparePrimary ? secondary : primary)->GetId(),
            skippedConversion);
        params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
        RSLayerInfo original;
        original.matrix = raw;
        original.dstRect = preparePrimary ? sample.localDst : sample.targetDst;
        for (const auto& target : { primary, secondary }) {
            auto layer = original;
            ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, target->GetId(), layer));
            EXPECT_TRUE(layer.matrix == (target == primary ? primaryMatrix : secondaryMatrix));
            ExpectDrmRect(layer.dstRect, target == primary ? sample.localDst : sample.targetDst);
        }
    }
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayScreenOffsetIndependent, TestSize.Level1)
{
    for (const auto& sample : DRM_DRAG_SAMPLES) {
        SCOPED_TRACE(sample.offsetX);
        auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
        RSScreenProperty property;
        property.Set<ScreenPropertyType::OFFSET>({ sample.offsetX, sample.offsetY });
        screen->SetScreenProperty(property);
        const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
        const auto prepare = MakeDrmLayerMatrix(sample.prepareX, sample.prepareY);
        auto node = CreateRecordedDrmNode(raw, prepare, screen);
        ASSERT_NE(node, nullptr);
        auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
        ASSERT_NE(params, nullptr);
        params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
        // The layer matrix stays in global coordinates and the render thread localizes it per display,
        // so the recorded conversion must restore the prepare matrix regardless of the screen offset.
        RSLayerInfo layer;
        layer.matrix = raw;
        layer.dstRect = sample.localDst;
        ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, screen->GetId(), layer));
        EXPECT_TRUE(layer.matrix == prepare);
        ExpectDrmRect(layer.dstRect, sample.localDst);
        EXPECT_EQ(layer.transformType, GraphicTransformType::GRAPHIC_ROTATE_270);
    }
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayQuarterTurns, TestSize.Level1)
{
    const float rotations[] = { RS_ROTATION_0, RS_ROTATION_90, RS_ROTATION_180, RS_ROTATION_270 };
    const Drawing::Point offsets[] = { { 0, 0 }, { 125, 2160 }, { 3840, 17 }, { -3840, -17 } };
    const GraphicIRect localDst = { 567, 789, 560, 1335 };
    constexpr float layerX = 467;
    constexpr float layerY = 733;
    for (const auto rotation : rotations) {
        for (const auto& offset : offsets) {
            Drawing::Matrix raw;
            raw.PreRotate(rotation);
            raw.PostTranslate(layerX, layerY);
            auto prepare = raw;
            prepare.PostTranslate(-raw.Get(Drawing::Matrix::SCALE_X) * offset.GetX() -
                raw.Get(Drawing::Matrix::SKEW_X) * offset.GetY(),
                -raw.Get(Drawing::Matrix::SKEW_Y) * offset.GetX() -
                raw.Get(Drawing::Matrix::SCALE_Y) * offset.GetY());
            auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
            auto node = CreateRecordedDrmNode(raw, prepare, screen);
            ASSERT_NE(node, nullptr);
            auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
            ASSERT_NE(params, nullptr);
            params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
            RSLayerInfo layer;
            layer.matrix = raw;
            layer.dstRect = localDst;
            ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, screen->GetId(), layer));
            EXPECT_TRUE(layer.matrix == prepare);
            ExpectDrmRect(layer.dstRect, localDst);
        }
    }
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayRealParentChain, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto parent = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(parent, nullptr);
    const Drawing::Point childPosition(20, 30);
    const Drawing::Point parentPosition(40, 50);
    const Drawing::Point stalePosition(-700, 800);
    Drawing::Matrix local;
    local.Translate(childPosition.GetX(), childPosition.GetY());
    Drawing::Matrix parentLocal;
    parentLocal.Translate(parentPosition.GetX(), parentPosition.GetY());
    Drawing::Matrix staleParent;
    staleParent.Translate(stalePosition.GetX(), stalePosition.GetY());
    const auto screenMatrix = MakeDrmLayerMatrix(0, DRM_PRIMARY_SCREEN.GetHeight());
    screen->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(screenMatrix, screenMatrix);
    parent->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(parentLocal, staleParent);
    parent->parent_ = screen;
    auto raw = local;
    raw.PostConcat(parentLocal);
    raw.PostConcat(screenMatrix);
    auto prepare = raw;
    prepare.PostTranslate(-DRM_DRAG_SAMPLES[1].offsetY, DRM_DRAG_SAMPLES[1].offsetX);
    auto node = CreateRecordedDrmNode(local, prepare, screen);
    ASSERT_NE(node, nullptr);
    node->parent_ = parent;
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    auto params = static_cast<RSSurfaceRenderParams*>(node->GetStagingRenderParams().get());
    ASSERT_NE(params, nullptr);
    params->SetLayerDstDisplay(node->GetDstRectDisplayNodeId());
    RSLayerInfo layer;
    layer.matrix = raw;
    layer.dstRect = DRM_DRAG_SAMPLES[0].localDst;
    ASSERT_TRUE(RSDrmUtil::ConvertCrossNodeLayerInfo(*params, screen->GetId(), layer));
    EXPECT_TRUE(layer.matrix == prepare);
    Drawing::Matrix conversion;
    ASSERT_TRUE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *node, *screen, conversion));
    auto cloneMatrix = local;
    cloneMatrix.PostConcat(staleParent);
    raw.PostConcat(conversion);
    EXPECT_TRUE(raw == cloneMatrix);
}

HWTEST_F(RSDrmUtilTest, RecordDstRectDisplayDisabledOrSingular, TestSize.Level1)
{
    const auto& sample = DRM_DRAG_SAMPLES[0];
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    const auto raw = MakeDrmLayerMatrix(sample.layerX, sample.layerY);
    auto node = CreateRecordedDrmNode(raw, raw, screen);
    ASSERT_NE(node, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    node->SetHwcGlobalPositionEnabled(false);
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
    node->SetHwcGlobalPositionEnabled(true);
    Drawing::Matrix singular;
    singular.Scale(0, 1, 0, 0);
    node->GetMutableRenderProperties().GetBoundsGeometry()->SetAbsMatrix(singular);
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
    node->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(singular, raw);
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
}

// Check both entry points: missing geometry must not leave a valid display record.
HWTEST_F(RSDrmUtilTest, CrossNodeConversionMissingGeometry, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto node = CreateRecordedDrmNode(Drawing::Matrix(), Drawing::Matrix(), screen);
    auto parent = RSTestUtil::CreateSurfaceNode();
    auto ancestor = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    ASSERT_NE(parent, nullptr);
    ASSERT_NE(ancestor, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    node->parent_ = parent;
    parent->parent_ = ancestor;
    parent->GetMutableRenderProperties().SetSandBox(Vector2f(0, 0));
    for (const auto& missing : { node, parent, ancestor }) {
        SCOPED_TRACE(missing->GetId());
        auto& properties = missing->GetMutableRenderProperties();
        auto geometry = std::move(properties.boundsGeo_);
        Drawing::Matrix conversion;
        EXPECT_FALSE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *node, *screen, conversion));
        node->SetDstRectDisplay(screen->GetId());
        RSDrmUtil::RecordDstRectDisplay(*node, screen);
        EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
        properties.boundsGeo_ = std::move(geometry);
    }
}

HWTEST_F(RSDrmUtilTest, CalcCrossNodeLayerConversionSingular, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto node = CreateRecordedDrmNode(Drawing::Matrix(), Drawing::Matrix(), screen);
    ASSERT_NE(node, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    Drawing::Matrix singular;
    singular.Scale(0, 1, 0, 0);
    node->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(singular, Drawing::Matrix());
    Drawing::Matrix conversion;
    EXPECT_FALSE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *node, *screen, conversion));
}

HWTEST_F(RSDrmUtilTest, CalcCrossNodeLayerConversionSandboxParent, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto node = CreateRecordedDrmNode(Drawing::Matrix(), Drawing::Matrix(), screen);
    auto clone = RSTestUtil::CreateSurfaceNode();
    auto parent = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    ASSERT_NE(clone, nullptr);
    ASSERT_NE(parent, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    node->parent_ = parent;
    parent->GetMutableRenderProperties().SetSandBox(Vector2f(0, 0));
    Drawing::Matrix parentAbs;
    parentAbs.Translate(CONVERSION_TRANSLATE_X, CONVERSION_TRANSLATE_Y);
    parent->GetMutableRenderProperties().GetBoundsGeometry()->ReplaceMatrix(Drawing::Matrix(), parentAbs);
    Drawing::Matrix conversion;
    // A sandbox node without ancestors provides no relative matrix; the parent chain should still end normally.
    ASSERT_TRUE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *clone, *screen, conversion));
    EXPECT_TRUE(conversion.IsIdentity());
    parent->parent_ = screen;
    ASSERT_TRUE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *clone, *screen, conversion));
    Drawing::Matrix expected;
    expected.Translate(-CONVERSION_TRANSLATE_X, -CONVERSION_TRANSLATE_Y);
    EXPECT_TRUE(conversion == expected);
}

HWTEST_F(RSDrmUtilTest, CalcCrossNodeLayerConversionCloneParentAndOffset, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    RSScreenProperty property;
    property.Set<ScreenPropertyType::OFFSET>({ static_cast<int32_t>(CROSS_SCREEN_OFFSET_X), CROSS_SCREEN_OFFSET_Y });
    screen->SetScreenProperty(property);
    auto node = CreateRecordedDrmNode(Drawing::Matrix(), Drawing::Matrix(), screen);
    auto clone = RSTestUtil::CreateSurfaceNode();
    auto parent = RSTestUtil::CreateSurfaceNode();
    ASSERT_NE(node, nullptr);
    ASSERT_NE(clone, nullptr);
    ASSERT_NE(parent, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    clone->parent_ = parent;
    auto& properties = parent->GetMutableRenderProperties();
    auto geometry = properties.GetBoundsGeometry();
    Drawing::Matrix parentAbs;
    parentAbs.Translate(CONVERSION_TRANSLATE_X, CONVERSION_TRANSLATE_Y);
    geometry->SetAbsMatrix(parentAbs);
    for (const bool globalPosition : { false, true }) {
        node->isGlobalPositionEnabled_ = globalPosition;
        for (const bool hasParentGeometry : { false, true }) {
            SCOPED_TRACE(globalPosition);
            SCOPED_TRACE(hasParentGeometry);
            properties.boundsGeo_ = hasParentGeometry ? geometry : nullptr;
            Drawing::Matrix conversion;
            EXPECT_TRUE(RSDrmUtil::CalcCrossNodeLayerConversion(*node, *clone, *screen, conversion));
            Drawing::Matrix expected;
            expected.Translate(
                (hasParentGeometry ? CONVERSION_TRANSLATE_X : 0) - (globalPosition ? CROSS_SCREEN_OFFSET_X : 0),
                (hasParentGeometry ? CONVERSION_TRANSLATE_Y : 0) - (globalPosition ? CROSS_SCREEN_OFFSET_Y : 0));
            EXPECT_TRUE(conversion == expected);
        }
    }
    properties.boundsGeo_ = geometry;
}

HWTEST_F(RSDrmUtilTest, UpdateDrmCrossNodeConversionMissingRecordOrParams, TestSize.Level1)
{
    auto screen = std::make_shared<RSScreenRenderNode>(GenerateNodeId(), GenerateScreenId());
    auto node = CreateRecordedDrmNode(Drawing::Matrix(), Drawing::Matrix(), screen);
    ASSERT_NE(node, nullptr);
    ASSERT_EQ(node->GetDstRectDisplayNodeId(), screen->GetId());
    const NodeId targetId = GenerateNodeId();
    Drawing::Matrix conversion;
    conversion.Translate(CONVERSION_TRANSLATE_X, CONVERSION_TRANSLATE_Y);
    RSDrmUtil::ClearDrmNodes();
    RSDrmUtil::UpdateDrmCrossNodeConversion(*node, targetId, conversion);
    const auto& matrices = node->GetCrossNodeLayerConversionMatrices();
    EXPECT_EQ(matrices.find(targetId), matrices.end());
    RSDrmUtil::RecordDstRectDisplay(*node, screen);
    EXPECT_EQ(node->GetDstRectDisplayNodeId(), INVALID_NODEID);
    RSDrmUtil::CollectDrmNodes(node);
    auto params = std::move(node->stagingRenderParams_);
    RSDrmUtil::UpdateDrmCrossNodeConversion(*node, targetId, conversion);
    auto it = matrices.find(targetId);
    // Restore the test node state before fatal assertions so TearDown is not affected.
    node->stagingRenderParams_ = std::move(params);
    ASSERT_NE(it, matrices.end());
    EXPECT_TRUE(it->second == conversion);
}

HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfoInvalidSourceSize, TestSize.Level1)
{
    const GraphicIRect dst = { -100, -50, 400, 200 };
    const GraphicIRect sources[] = { { 0, 0, 0, DEFAULT_CANVAS_HEIGHT }, { 0, 0, DEFAULT_CANVAS_WIDTH, 0 },
        { 0, 0, -static_cast<int32_t>(DEFAULT_CANVAS_WIDTH), DEFAULT_CANVAS_HEIGHT },
        { 0, 0, DEFAULT_CANVAS_WIDTH, -static_cast<int32_t>(DEFAULT_CANVAS_HEIGHT) } };
    for (const auto& src : sources) {
        SCOPED_TRACE(src.w);
        SCOPED_TRACE(src.h);
        RSLayerInfo layer;
        layer.dstRect = dst;
        layer.srcRect = src;
        const auto original = layer;
        CropDrmLayer(DRM_PRIMARY_SCREEN, layer);
        ExpectDrmLayerGeometry(layer, original);
    }
}

HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfoSubpixelSize, TestSize.Level1)
{
    constexpr float subpixelSize = 0.5f;
    constexpr float outsideOffset = -50.0f;
    constexpr float visibleExtent = 100.0f;
    // The float rects intersect and get cropped, but the integer width or height becomes zero.
    const Drawing::Rect composedRects[] = { { 0, outsideOffset, subpixelSize, visibleExtent },
        { outsideOffset, 0, visibleExtent, subpixelSize } };
    for (const auto& composed : composedRects) {
        RSLayerInfo layer;
        layer.dstRect = CONVERSION_TEST_DST;
        layer.srcRect = DRM_VIDEO_SRC;
        const auto original = layer;
        RSDrmUtil::CropCrossNodeLayerInfo(composed, DRM_PRIMARY_SCREEN, layer);
        ExpectDrmLayerGeometry(layer, original);
    }
}

HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfoQuarterTurns, TestSize.Level1)
{
    const GraphicIRect dst = { -100, -50, 400, 200 };
    const GraphicIRect src = { 0, 0, 800, 400 };
    const GraphicIRect expectedDst = { 0, 0, 300, 150 };
    const GraphicTransformType transforms[] = { GraphicTransformType::GRAPHIC_ROTATE_NONE,
        GraphicTransformType::GRAPHIC_ROTATE_90, GraphicTransformType::GRAPHIC_ROTATE_180,
        GraphicTransformType::GRAPHIC_ROTATE_270, GraphicTransformType::GRAPHIC_FLIP_H,
        GraphicTransformType::GRAPHIC_FLIP_V };
    const GraphicIRect expectedSources[] = { { 200, 100, 600, 300 }, { 200, 0, 600, 300 }, { 0, 0, 600, 300 },
        { 0, 100, 600, 300 }, { 0, 100, 600, 300 }, { 200, 0, 600, 300 } };
    size_t index = 0;
    for (const auto transform : transforms) {
        RSLayerInfo layer;
        layer.dstRect = dst;
        layer.srcRect = src;
        layer.transformType = transform;
        CropDrmLayer(DRM_PRIMARY_SCREEN, layer);
        ExpectDrmRect(layer.dstRect, expectedDst);
        ExpectDrmRect(layer.srcRect, expectedSources[index++]);
    }
}

HWTEST_F(RSDrmUtilTest, CropCrossNodeLayerInfoPrimaryCompression, TestSize.Level1)
{
    const GraphicIRect destinations[] = { { 919, -9, 560, 1335 }, { 844, -1333, 560, 1335 } };
    const GraphicIRect expectedSources[] = { { 0, 0, 1908, 804 }, { 0, 0, 3, 804 } };
    size_t index = 0;
    for (const auto& dst : destinations) {
        RSLayerInfo layer;
        layer.dstRect = dst;
        layer.srcRect = DRM_VIDEO_SRC;
        layer.transformType = GraphicTransformType::GRAPHIC_ROTATE_270;
        CropDrmLayer(DRM_PRIMARY_SCREEN, layer);
        ExpectDrmRect(layer.dstRect, { dst.x, 0, dst.w, dst.y + dst.h });
        ExpectDrmRect(layer.srcRect, expectedSources[index++]);
    }
}
}