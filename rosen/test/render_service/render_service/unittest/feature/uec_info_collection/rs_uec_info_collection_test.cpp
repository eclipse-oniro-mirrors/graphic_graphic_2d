/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "pipeline/rs_test_util.h"

#include "drawable/rs_screen_render_node_drawable.h"
#include "drawable/rs_surface_render_node_drawable.h"
#include "feature/uec_info_collection/rs_uec_info_collection.h"
#include "params/rs_surface_render_params.h"
#include "pipeline/main_thread/rs_main_thread.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::DrawableV2;

namespace OHOS::Rosen {
class RSUecInfoCollectionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSUecInfoCollectionTest::SetUpTestCase()
{
    RSTestUtil::InitRenderNodeGC();
}
void RSUecInfoCollectionTest::TearDownTestCase() {}
// secUIExtensionNodes_ is a process wide static map filled by SetIsOnTheTree. Clear it before every test so that
// each test only sees the nodes it registers itself and does not depend on the tests that ran before it.
void RSUecInfoCollectionTest::SetUp()
{
    RSSurfaceRenderNode::secUIExtensionNodes_.clear();
}
void RSUecInfoCollectionTest::TearDown() {}


/*
 * @tc.name: UIExtensionFindAndTraverseAncestor_001
 * @tc.desc: test when node map is empty or host node is not surface node, expect empty callback data
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, UIExtensionFindAndTraverseAncestor_001, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    RSSurfaceRenderNode::secUIExtensionNodes_.insert(std::pair<NodeId, NodeId>(uiExtensionNodeId, hostNodeId));
    // empty nodeMap
    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_TRUE(callbackData.empty());
    // hostnode is not surface node
    auto canvasNode = std::make_shared<RSRenderNode>(hostNodeId);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, canvasNode));
    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_TRUE(callbackData.empty());
}

/*
 * @tc.name: UIExtensionFindAndTraverseAncestor_002
 * @tc.desc: test when host node is surface node and one uiExtension child, callback data is not empty
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, UIExtensionFindAndTraverseAncestor_002, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    // hostnode is surface node
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    RSSurfaceRenderNodeConfig config = { .id = uiExtensionNodeId,
                                         .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto uiExtensionNode = std::make_shared<RSSurfaceRenderNode>(config);
    hostNode->AddChild(uiExtensionNode);
    hostNode->GenerateFullChildrenList();
    uiExtensionNode->SetIsOnTheTree(true, hostNodeId, INVALID_NODEID, INVALID_NODEID);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_FALSE(callbackData.empty());
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_001
 * @tc.desc: test when host node is nullptr, callback data is empty
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_001, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId hostNodeId = 0;
    // hostnode is surface node
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    hostNode->AddChild(nullptr);
    hostNode->GenerateFullChildrenList();
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_TRUE(callbackData.empty());
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_002
 * @tc.desc: test when the node does not need to be collected, callback data is empty
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_002, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId hostNodeId = 0;
    NodeId childNodeId = 1;
    // hostnode is surface node
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    auto childNode = std::make_shared<RSRenderNode>(childNodeId);
    hostNode->AddChild(childNode);
    hostNode->GenerateFullChildrenList();
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_TRUE(callbackData.empty());
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_003
 * @tc.desc: test when the node collected after UIExtension, callback data is not empty
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_003, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    // hostnode is surface node
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    RSSurfaceRenderNodeConfig config = { .id = uiExtensionNodeId,
                                         .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto uiExtensionNode = std::make_shared<RSSurfaceRenderNode>(config);
    hostNode->AddChild(uiExtensionNode);
    NodeId canvasNodeId = 2;
    auto upperNode = std::make_shared<RSRenderNode>(canvasNodeId);
    hostNode->AddChild(upperNode);

    hostNode->GenerateFullChildrenList();
    uiExtensionNode->SetIsOnTheTree(true, hostNodeId, INVALID_NODEID, INVALID_NODEID);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    ASSERT_FALSE(callbackData.empty());
    ASSERT_FALSE(callbackData[hostNodeId].empty());
    ASSERT_FALSE(callbackData[hostNodeId][0].upperNodes.empty());
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_004
 * @tc.desc: test when the traversal depth exceeds the limit, traversal stops and reports error
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_004, TestSize.Level2)
{
    constexpr int maxDepth = UI_EXTENSION_TRAVERSE_MAX_DEPTH;
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    RSSurfaceRenderNodeConfig config = { .id = uiExtensionNodeId,
                                         .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto uiExtensionNode = std::make_shared<RSSurfaceRenderNode>(config);
    hostNode->AddChild(uiExtensionNode);
    // nodes after the UIExtension are collected as upper nodes only while ChildrenHasUIExtension is true,
    // so the chain makes the traversal descend level by level until the depth limit is reached.
    std::shared_ptr<RSRenderNode> parentNode = hostNode;
    for (int i = 0; i < maxDepth + 2; ++i) {
        auto chainNode = std::make_shared<RSRenderNode>(static_cast<NodeId>(i + 2));
        chainNode->childrenHasUIExtension_ = true;
        parentNode->AddChild(chainNode);
        parentNode->GenerateFullChildrenList();
        parentNode = chainNode;
    }
    uiExtensionNode->SetIsOnTheTree(true, hostNodeId, INVALID_NODEID, INVALID_NODEID);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    // depth starts from 0 at the host children, so depths in [0, maxDepth] are traversed and the rest is rejected.
    ASSERT_EQ(callbackData[hostNodeId][0].upperNodes.size(), static_cast<size_t>(maxDepth) + 1);
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_005
 * @tc.desc: test when the node is nullptr, callback data is empty
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_005, TestSize.Level2)
{
    UIExtensionCallbackData callbackData;
    RSUecInfoCollection::UIExtensionTraverseContext context;
    context.hostId = 1;

    RSUecInfoCollection::TraverseAndCollectUIExtensionInfo(nullptr, context, callbackData);
    ASSERT_TRUE(callbackData.empty());
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_006
 * @tc.desc: test when an upper node covers an unobscured UIExtension, the upper node is recorded
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_006, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    NodeId upperNodeId = 2;
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    RSSurfaceRenderNodeConfig config = { .id = uiExtensionNodeId,
                                         .nodeType = RSSurfaceNodeType::UI_EXTENSION_COMMON_NODE };
    auto uiExtensionNode = std::make_shared<RSSurfaceRenderNode>(config);
    uiExtensionNode->SetUIExtensionUnobscured(true);
    auto upperNode = std::make_shared<RSRenderNode>(upperNodeId);
    hostNode->AddChild(uiExtensionNode);
    hostNode->AddChild(upperNode);
    hostNode->GenerateFullChildrenList();
    uiExtensionNode->SetIsOnTheTree(true, hostNodeId, INVALID_NODEID, INVALID_NODEID);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData, true);
    ASSERT_FALSE(callbackData.empty());
    ASSERT_FALSE(callbackData[hostNodeId].empty());
    ASSERT_EQ(callbackData[hostNodeId][0].upperNodes.size(), 1);
}

/*
 * @tc.name: TraverseAndCollectUIExtensionInfo_007
 * @tc.desc: test when the UIExtension is nested in a container, a later sibling of the container is recorded
 *           as an upper node
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, TraverseAndCollectUIExtensionInfo_007, TestSize.Level2)
{
    RSRenderNodeMap nodeMap;
    UIExtensionCallbackData callbackData;
    NodeId uiExtensionNodeId = 0;
    NodeId hostNodeId = 1;
    NodeId containerNodeId = 2;
    NodeId upperNodeId = 3;
    // hostNode -> [containerNode -> [uiExtensionNode], upperNode]
    auto hostNode = std::make_shared<RSSurfaceRenderNode>(hostNodeId);
    RSSurfaceRenderNodeConfig config = { .id = uiExtensionNodeId,
                                         .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto uiExtensionNode = std::make_shared<RSSurfaceRenderNode>(config);
    auto containerNode = std::make_shared<RSRenderNode>(containerNodeId);
    containerNode->AddChild(uiExtensionNode);
    containerNode->GenerateFullChildrenList();
    auto upperNode = std::make_shared<RSRenderNode>(upperNodeId);
    hostNode->AddChild(containerNode);
    // the node tree only keeps weak references to its children, so upperNode has to stay alive until the traversal
    hostNode->AddChild(upperNode);
    hostNode->GenerateFullChildrenList();
    uiExtensionNode->SetIsOnTheTree(true, hostNodeId, INVALID_NODEID, INVALID_NODEID);
    pid_t hostNodePid = ExtractPid(hostNodeId);
    nodeMap.renderNodeMap_[hostNodePid].insert(std::pair(hostNodeId, hostNode));

    RSUecInfoCollection::UIExtensionFindAndTraverseAncestor(nodeMap, callbackData);
    // upperNode is one level shallower than uiExtensionNode, so the UIExtension index has to travel back up
    ASSERT_EQ(callbackData[hostNodeId].size(), 1);
    ASSERT_EQ(callbackData[hostNodeId][0].upperNodes.size(), 1);
}

/*
 * @tc.name: LogUpperNodeCoverSecUec_001
 * @tc.desc: test when the UIExtension is unobscured, nothing is logged
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, LogUpperNodeCoverSecUec_001, TestSize.Level2)
{
    RectI uecRect(0, 0, 100, 100);
    RectI upperRect(50, 50, 100, 100);
    ASSERT_TRUE(uecRect.Intersect(upperRect));
    // the rects intersect, but the UIExtension is unobscured and only the secure one is concerned.
    RSUecInfoCollection::LogUpperNodeCoverSecUec(true, uecRect, 1, upperRect);
}

/*
 * @tc.name: LogUpperNodeCoverSecUec_002
 * @tc.desc: test when the upper node rect has no intersection with the secure UIExtension rect, nothing is logged
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, LogUpperNodeCoverSecUec_002, TestSize.Level2)
{
    RectI uecRect(0, 0, 100, 100);
    RectI upperRect(200, 200, 100, 100);
    ASSERT_FALSE(uecRect.Intersect(upperRect));
    RSUecInfoCollection::LogUpperNodeCoverSecUec(false, uecRect, 1, upperRect);
    // empty rect has no intersection with any rect.
    RectI emptyRect;
    RSUecInfoCollection::LogUpperNodeCoverSecUec(false, uecRect, 1, emptyRect);
    RSUecInfoCollection::LogUpperNodeCoverSecUec(false, emptyRect, 1, upperRect);
}

/*
 * @tc.name: LogUpperNodeCoverSecUec_003
 * @tc.desc: test when an upper node covers a secure UIExtension, the cover info is logged
 * @tc.type: FUNC
 * @tc.require: issue27277
 */
HWTEST_F(RSUecInfoCollectionTest, LogUpperNodeCoverSecUec_003, TestSize.Level2)
{
    RectI uecRect(0, 0, 100, 100);
    RectI upperRect(50, 50, 100, 100);
    ASSERT_TRUE(uecRect.Intersect(upperRect));
    // the rects intersect and the UIExtension is secure. The log is rate limited by
    // UEC_INFO_COLLECTION_LOG_LIMITED, which always prints on the first call, so the log is printed here.
    RSUecInfoCollection::LogUpperNodeCoverSecUec(false, uecRect, 1, upperRect);
}

} // namespace OHOS::Rosen
