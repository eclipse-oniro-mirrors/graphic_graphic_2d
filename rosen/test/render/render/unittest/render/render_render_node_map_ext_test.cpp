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

#include "pipeline/rs_canvas_drawing_render_node.h"
#include "pipeline/rs_canvas_render_node.h"
#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_render_node_map.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_handler.h"
#include "pipeline/rs_surface_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr uint32_t PID_BITS = 32u;
constexpr pid_t HOST_PID = 1000;
constexpr pid_t GUEST_PID = 2000;
constexpr uint64_t BASE_NODE_ID = 1;
constexpr ScreenId DEFAULT_SCREEN_ID = 1;
constexpr uint64_t TOKEN_APP = 1001;
constexpr uint64_t TOKEN_SIBLING = 1002;
} // namespace

class RenderNodeMapExtTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};

    static NodeId MakeNodeId(pid_t pid, uint64_t nodeId)
    {
        return NodeId((static_cast<uint64_t>(pid) << PID_BITS) | nodeId);
    }
};

void RenderNodeMapExtTest::SetUpTestCase() {}
void RenderNodeMapExtTest::TearDownTestCase() {}
void RenderNodeMapExtTest::SetUp() {}
void RenderNodeMapExtTest::TearDown() {}

HWTEST_F(RenderNodeMapExtTest, RegisterAndUnregisterRenderNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto node = std::make_shared<RSRenderNode>(id);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 1);
    ASSERT_EQ(rsRenderNodeMap.GetRenderNode(id), node);

    rsRenderNodeMap.UnregisterRenderNode(id);
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 0);
    ASSERT_EQ(rsRenderNodeMap.GetRenderNode(id), nullptr);
}

HWTEST_F(RenderNodeMapExtTest, RegisterDuplicateRenderNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto node = std::make_shared<RSRenderNode>(id);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_FALSE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 1);
}

HWTEST_F(RenderNodeMapExtTest, GetRenderNodeWithUnknownId001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId unknownId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    ASSERT_EQ(rsRenderNodeMap.GetRenderNode(unknownId), nullptr);
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 0);
}

HWTEST_F(RenderNodeMapExtTest, FilterNodeByPidOnlyRemovesTargetPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto hostNode = std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID));
    auto guestNode = std::make_shared<RSRenderNode>(MakeNodeId(GUEST_PID, BASE_NODE_ID));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(hostNode));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(guestNode));
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 2);

    rsRenderNodeMap.FilterNodeByPid(HOST_PID, true);
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 1);
    ASSERT_EQ(rsRenderNodeMap.GetRenderNode(guestNode->GetId()), guestNode);
    rsRenderNodeMap.FilterNodeByPid(GUEST_PID, true);
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 0);
}

HWTEST_F(RenderNodeMapExtTest, ContainPidAndNodeCountByPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_FALSE(rsRenderNodeMap.ContainPid(HOST_PID));

    RSSurfaceRenderNodeConfig config = { .id = MakeNodeId(HOST_PID, BASE_NODE_ID) };
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(surfaceNode));
    ASSERT_TRUE(rsRenderNodeMap.ContainPid(HOST_PID));
    ASSERT_EQ(rsRenderNodeMap.GetNodeCountByPid(HOST_PID), 1);
    ASSERT_EQ(rsRenderNodeMap.GetNodeCountByPid(GUEST_PID), 0);
}

HWTEST_F(RenderNodeMapExtTest, TraversalNodesVisitsAllNodes001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID))));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(
        std::make_shared<RSRenderNode>(MakeNodeId(GUEST_PID, BASE_NODE_ID + 1))));

    uint64_t visitedCount = 0;
    auto counter = [&visitedCount](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node != nullptr) {
            visitedCount++;
        }
    };
    rsRenderNodeMap.TraversalNodes(counter);
    ASSERT_EQ(visitedCount, 2);
}

HWTEST_F(RenderNodeMapExtTest, TraversalNodesByPidVisitsOnlyTargetPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID))));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(
        std::make_shared<RSRenderNode>(MakeNodeId(GUEST_PID, BASE_NODE_ID + 1))));

    uint64_t visitedCount = 0;
    auto counter = [&visitedCount](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node != nullptr) {
            visitedCount++;
        }
    };
    rsRenderNodeMap.TraversalNodesByPid(HOST_PID, counter);
    ASSERT_EQ(visitedCount, 1);
    rsRenderNodeMap.TraversalNodesByPid(GUEST_PID, counter);
    ASSERT_EQ(visitedCount, 2);
}

HWTEST_F(RenderNodeMapExtTest, TraverseSurfaceNodesVisitsSurfaceNodes001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    RSSurfaceRenderNodeConfig config = { .id = MakeNodeId(HOST_PID, BASE_NODE_ID) };
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(std::make_shared<RSSurfaceRenderNode>(config)));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(
        std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID + 1))));

    uint64_t visitedCount = 0;
    auto counter = [&visitedCount](const std::shared_ptr<RSSurfaceRenderNode>& node) {
        if (node != nullptr) {
            visitedCount++;
        }
    };
    rsRenderNodeMap.TraverseSurfaceNodes(counter);
    ASSERT_EQ(visitedCount, 1);
}

HWTEST_F(RenderNodeMapExtTest, TraverseScreenAndLogicalDisplayNodes001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    uint64_t screenCount = 0;
    uint64_t displayCount = 0;
    rsRenderNodeMap.TraverseScreenNodes(
        [&screenCount](const std::shared_ptr<RSScreenRenderNode>& node) { screenCount++; });
    rsRenderNodeMap.TraverseLogicalDisplayNodes(
        [&displayCount](const std::shared_ptr<RSLogicalDisplayRenderNode>& node) { displayCount++; });
    ASSERT_EQ(screenCount, 0);
    ASSERT_EQ(displayCount, 0);
}

HWTEST_F(RenderNodeMapExtTest, ObtainLauncherNodeIdWithWindowTypes001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    std::shared_ptr<RSSurfaceRenderNode> nullNode = nullptr;
    rsRenderNodeMap.ObtainLauncherNodeId(nullNode);
    ASSERT_EQ(rsRenderNodeMap.GetEntryViewNodeId(), 0);

    NodeId desktopId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    RSSurfaceRenderNodeConfig desktopConfig = {
        .id = desktopId, .surfaceWindowType = SurfaceWindowType::SCB_DESKTOP
    };
    rsRenderNodeMap.ObtainLauncherNodeId(std::make_shared<RSSurfaceRenderNode>(desktopConfig));
    ASSERT_EQ(rsRenderNodeMap.GetEntryViewNodeId(), desktopId);

    NodeId wallpaperId = MakeNodeId(HOST_PID, BASE_NODE_ID + 1);
    RSSurfaceRenderNodeConfig wallpaperConfig = {
        .id = wallpaperId, .surfaceWindowType = SurfaceWindowType::SCB_WALLPAPER
    };
    rsRenderNodeMap.ObtainLauncherNodeId(std::make_shared<RSSurfaceRenderNode>(wallpaperConfig));
    ASSERT_EQ(rsRenderNodeMap.GetWallPaperViewNodeId(), wallpaperId);

    NodeId negativeId = MakeNodeId(HOST_PID, BASE_NODE_ID + 2);
    RSSurfaceRenderNodeConfig negativeConfig = {
        .id = negativeId, .surfaceWindowType = SurfaceWindowType::SCB_NEGATIVE_SCREEN
    };
    rsRenderNodeMap.ObtainLauncherNodeId(std::make_shared<RSSurfaceRenderNode>(negativeConfig));
    ASSERT_EQ(rsRenderNodeMap.GetNegativeScreenNodeId(), negativeId);
}

HWTEST_F(RenderNodeMapExtTest, ObtainScreenLockWindowNodeIdWithWindowType001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId screenLockId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    RSSurfaceRenderNodeConfig config = {
        .id = screenLockId, .surfaceWindowType = SurfaceWindowType::SCB_SCREEN_LOCK
    };
    rsRenderNodeMap.ObtainScreenLockWindowNodeId(std::make_shared<RSSurfaceRenderNode>(config));
    ASSERT_EQ(rsRenderNodeMap.GetScreenLockWindowNodeId(), screenLockId);
}

HWTEST_F(RenderNodeMapExtTest, GetVisibleLeashWindowCountOnEmptyMap001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_EQ(rsRenderNodeMap.GetVisibleLeashWindowCount(), 0);

    RSSurfaceRenderNodeConfig config = { .id = MakeNodeId(HOST_PID, BASE_NODE_ID) };
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(std::make_shared<RSSurfaceRenderNode>(config)));
    ASSERT_FALSE(rsRenderNodeMap.surfaceNodeMap_.empty());
    rsRenderNodeMap.GetVisibleLeashWindowCount();
}

HWTEST_F(RenderNodeMapExtTest, RegisterNeedAttachedNodeAndClear001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto node = std::make_shared<RSSurfaceRenderNode>(MakeNodeId(getpid(), BASE_NODE_ID));
    ASSERT_TRUE(rsRenderNodeMap.needAttachedNode_.empty());
    rsRenderNodeMap.RegisterNeedAttachedNode(node);
    ASSERT_EQ(rsRenderNodeMap.needAttachedNode_.size(), 1);
    rsRenderNodeMap.ClearNeedAttachedNode();
    ASSERT_TRUE(rsRenderNodeMap.needAttachedNode_.empty());
}

HWTEST_F(RenderNodeMapExtTest, AttachToDisplayWithoutDisplayNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    RSSurfaceRenderNodeConfig config = { .id = MakeNodeId(HOST_PID, BASE_NODE_ID) };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_NE(node, nullptr);
    ASSERT_FALSE(rsRenderNodeMap.AttachToDisplay(node, DEFAULT_SCREEN_ID, false));
    ASSERT_FALSE(rsRenderNodeMap.AttachToDisplay(node, DEFAULT_SCREEN_ID, true));
}

HWTEST_F(RenderNodeMapExtTest, GetAnimationFallbackNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_EQ(rsRenderNodeMap.GetAnimationFallbackNode(), nullptr);

    auto fallbackNode = std::make_shared<RSRenderNode>(0);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(fallbackNode));
    ASSERT_EQ(rsRenderNodeMap.GetAnimationFallbackNode(), fallbackNode);

    rsRenderNodeMap.UnregisterRenderNode(0);
    ASSERT_EQ(rsRenderNodeMap.GetAnimationFallbackNode(), nullptr);
}

HWTEST_F(RenderNodeMapExtTest, RegisterUnTreeNodeAndUnRegister001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId nodeId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    ASSERT_FALSE(rsRenderNodeMap.UnRegisterUnTreeNode(nodeId));
    rsRenderNodeMap.RegisterUnTreeNode(nodeId);
    ASSERT_TRUE(rsRenderNodeMap.UnRegisterUnTreeNode(nodeId));
    ASSERT_FALSE(rsRenderNodeMap.UnRegisterUnTreeNode(nodeId));
}

HWTEST_F(RenderNodeMapExtTest, MoveRenderNodeMapDropsNodesOfPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto node = std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 1);

    auto subRenderNodeMap = std::make_shared<std::unordered_map<NodeId, std::shared_ptr<RSBaseRenderNode>>>();
    rsRenderNodeMap.MoveRenderNodeMap(subRenderNodeMap, HOST_PID);
    ASSERT_EQ(subRenderNodeMap->size(), 1);
    ASSERT_EQ(subRenderNodeMap->at(node->GetId()), node);
    ASSERT_EQ(rsRenderNodeMap.GetSize(), 0);

    rsRenderNodeMap.MoveRenderNodeMap(nullptr, HOST_PID);
}

HWTEST_F(RenderNodeMapExtTest, AuthorizeAndRevokeUIExtensionPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId extensionId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    RSSurfaceRenderNodeConfig config = {
        .id = extensionId, .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE
    };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(extensionId, GUEST_PID));
    ASSERT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(extensionId), 0);

    ASSERT_TRUE(rsRenderNodeMap.AuthorizeUIExtensionPid(extensionId, GUEST_PID, true));
    ASSERT_TRUE(rsRenderNodeMap.IsUIExtensionAuthorized(extensionId, GUEST_PID));
    ASSERT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(extensionId), GUEST_PID);

    ASSERT_TRUE(rsRenderNodeMap.RevokeUIExtensionPid(extensionId, GUEST_PID));
    ASSERT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(extensionId, GUEST_PID));
}

HWTEST_F(RenderNodeMapExtTest, PreAuthorizationSurvivesRegistration001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId extensionId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    ASSERT_TRUE(rsRenderNodeMap.AuthorizeUIExtensionPid(extensionId, GUEST_PID, true));

    RSSurfaceRenderNodeConfig config = {
        .id = extensionId, .nodeType = RSSurfaceNodeType::UI_EXTENSION_COMMON_NODE
    };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_TRUE(rsRenderNodeMap.IsUIExtensionAuthorized(extensionId, GUEST_PID));

    rsRenderNodeMap.UnregisterRenderNode(extensionId);
    ASSERT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(extensionId, GUEST_PID));
    ASSERT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(extensionId), 0);
}

HWTEST_F(RenderNodeMapExtTest, PendingUIBufferEntryWithLeashParent001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto leashParent = std::make_shared<RSSurfaceRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID));
    leashParent->nodeType_ = RSSurfaceNodeType::LEASH_WINDOW_NODE;
    auto appWindow = std::make_shared<RSSurfaceRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID + 1));
    auto sibling = std::make_shared<RSSurfaceRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID + 2));
    ASSERT_NE(appWindow, nullptr);
    ASSERT_NE(sibling, nullptr);

    rsRenderNodeMap.AddPendingUIBufferEntry(appWindow);
    ASSERT_FALSE(rsRenderNodeMap.HasPendingUIBufferEntry(appWindow->GetId()));

    leashParent->AddChild(appWindow);
    leashParent->AddChild(sibling);
    appWindow->SetUIContextToken(TOKEN_APP);
    sibling->SetUIContextToken(TOKEN_SIBLING);
    rsRenderNodeMap.AddPendingUIBufferEntry(appWindow);
    ASSERT_TRUE(rsRenderNodeMap.HasPendingUIBufferEntry(appWindow->GetId()));
    ASSERT_TRUE(rsRenderNodeMap.HasPendingUIBufferEntry(sibling->GetId()));
    ASSERT_EQ(rsRenderNodeMap.GetPendingUIBufferLeashId(appWindow->GetId()), leashParent->GetId());

    rsRenderNodeMap.RemovePendingUIBufferEntry(appWindow->GetId());
    rsRenderNodeMap.RemovePendingUIBufferEntry(sibling->GetId());
    ASSERT_FALSE(rsRenderNodeMap.HasPendingUIBufferEntry(appWindow->GetId()));
    ASSERT_EQ(rsRenderNodeMap.GetPendingUIBufferLeashId(appWindow->GetId()), INVALID_NODEID);
}

HWTEST_F(RenderNodeMapExtTest, RegisterSurfaceHandlerAndRemove001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId nodeId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    ASSERT_EQ(rsRenderNodeMap.GetSurfaceHandler(nodeId, false), nullptr);

    auto surfaceHandler = std::make_shared<RSSurfaceHandler>(nodeId);
    rsRenderNodeMap.RegisterSurfaceHandler(nodeId, surfaceHandler);
    ASSERT_EQ(rsRenderNodeMap.GetSurfaceHandler(nodeId, false), surfaceHandler);

    rsRenderNodeMap.RemoveSurfaceHandlerInfo(nodeId);
    ASSERT_EQ(rsRenderNodeMap.GetSurfaceHandler(nodeId, false), nullptr);
}

HWTEST_F(RenderNodeMapExtTest, UnregisterSurfaceHandlerByPid001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId hostNodeId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    NodeId guestNodeId = MakeNodeId(GUEST_PID, BASE_NODE_ID);
    rsRenderNodeMap.RegisterSurfaceHandler(hostNodeId, std::make_shared<RSSurfaceHandler>(hostNodeId));
    rsRenderNodeMap.RegisterSurfaceHandler(guestNodeId, std::make_shared<RSSurfaceHandler>(guestNodeId));

    rsRenderNodeMap.UnregisterSurfaceHandlerByPid(HOST_PID);
    ASSERT_EQ(rsRenderNodeMap.GetSurfaceHandler(hostNodeId, false), nullptr);
    ASSERT_NE(rsRenderNodeMap.GetSurfaceHandler(guestNodeId, false), nullptr);
}

HWTEST_F(RenderNodeMapExtTest, IsResidentProcessNodeWithNormalNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId nodeId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    RSSurfaceRenderNodeConfig config = { .id = nodeId };
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(std::make_shared<RSSurfaceRenderNode>(config)));
    ASSERT_FALSE(rsRenderNodeMap.IsResidentProcessNode(nodeId));
}

HWTEST_F(RenderNodeMapExtTest, GetSelfDrawingNodeInProcessWithOffTreeNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    RSSurfaceRenderNodeConfig config = {
        .id = MakeNodeId(HOST_PID, BASE_NODE_ID), .nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE
    };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    ASSERT_FALSE(node->IsOnTheTree());
    ASSERT_TRUE(rsRenderNodeMap.GetSelfDrawingNodeInProcess(HOST_PID).empty());
}

HWTEST_F(RenderNodeMapExtTest, GetSelfDrawSurfaceNameByPidAndUniqueIdOnEmptyMap001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    ASSERT_EQ(rsRenderNodeMap.GetSelfDrawSurfaceNameByPidAndUniqueId(HOST_PID, 0), "");

    RSSurfaceRenderNodeConfig config = {
        .id = MakeNodeId(HOST_PID, BASE_NODE_ID),
        .name = "selfDrawSurface",
        .nodeType = RSSurfaceNodeType::SELF_DRAWING_NODE
    };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    rsRenderNodeMap.surfaceNodeMap_[config.id] = node;
    ASSERT_EQ(rsRenderNodeMap.GetSelfDrawSurfaceNameByPidAndUniqueId(HOST_PID, 0), "");
}

HWTEST_F(RenderNodeMapExtTest, FilterNodeByPidWithScreenAndLogicalDisplayNodes001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId screenNodeId = MakeNodeId(HOST_PID, BASE_NODE_ID);
    auto screenRenderNode = std::make_shared<RSScreenRenderNode>(screenNodeId, DEFAULT_SCREEN_ID, context);
    rsRenderNodeMap.screenNodeMap_.emplace(screenNodeId, screenRenderNode);

    RSDisplayNodeConfig displayConfig;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(screenNodeId, displayConfig);
    rsRenderNodeMap.logicalDisplayNodeMap_[screenNodeId] = displayNode;

    rsRenderNodeMap.FilterNodeByPid(HOST_PID);
    ASSERT_FALSE(rsRenderNodeMap.logicalDisplayNodeMap_.empty());
    rsRenderNodeMap.screenNodeMap_.clear();
    rsRenderNodeMap.FilterNodeByPid(HOST_PID);
    ASSERT_TRUE(rsRenderNodeMap.renderNodeMap_.empty());
}

HWTEST_F(RenderNodeMapExtTest, DestroyTokenNodeWithoutMatchingNode001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    auto node = std::make_shared<RSRenderNode>(MakeNodeId(HOST_PID, BASE_NODE_ID));
    ASSERT_TRUE(rsRenderNodeMap.RegisterRenderNode(node));
    rsRenderNodeMap.DestroyTokenNode(HOST_PID, TOKEN_APP);
    ASSERT_EQ(rsRenderNodeMap.GetRenderNode(node->GetId()), node);
}

HWTEST_F(RenderNodeMapExtTest, TraverseCanvasDrawingNodesOnEmptyMap001, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    uint64_t canvasDrawingCount = 0;
    rsRenderNodeMap.TraverseCanvasDrawingNodes(
        [&canvasDrawingCount](const std::shared_ptr<RSCanvasDrawingRenderNode>& node) { canvasDrawingCount++; });
    ASSERT_EQ(canvasDrawingCount, 0);
}
} // namespace OHOS::Rosen
