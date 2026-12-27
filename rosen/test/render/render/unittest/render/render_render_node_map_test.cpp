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

#include <algorithm>

#include "gtest/gtest.h"

#include "pipeline/rs_logical_display_render_node.h"
#include "pipeline/rs_render_node_map.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_handler.h"
#include "pipeline/rs_surface_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RenderNodeMapTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    static inline NodeId id;
    static inline std::weak_ptr<RSContext> context = {};
};

void RenderNodeMapTest::SetUpTestCase() {}
void RenderNodeMapTest::TearDownTestCase() {}
void RenderNodeMapTest::SetUp() {}
void RenderNodeMapTest::TearDown() {}

/**
 * @tc.name: ObtainLauncherNodeId
 * @tc.desc: test results of ObtainLauncherNodeId
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, ObtainLauncherNodeId, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode = nullptr;
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.ObtainLauncherNodeId(surfaceNode);
    ASSERT_EQ(rsRenderNodeMap.GetEntryViewNodeId(), 0);

    NodeId id = 1;
    RSSurfaceRenderNodeConfig config = { .id = id, .surfaceWindowType = SurfaceWindowType::SCB_DESKTOP };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    rsRenderNodeMap.ObtainLauncherNodeId(node);

    config.surfaceWindowType = SurfaceWindowType::SCB_WALLPAPER;
    node = std::make_shared<RSSurfaceRenderNode>(config);
    rsRenderNodeMap.ObtainLauncherNodeId(node);

    config.surfaceWindowType = SurfaceWindowType::SCB_NEGATIVE_SCREEN;
    node = std::make_shared<RSSurfaceRenderNode>(config);
    rsRenderNodeMap.ObtainLauncherNodeId(node);

    ASSERT_EQ(rsRenderNodeMap.entryViewNodeId_, 1);
    ASSERT_EQ(rsRenderNodeMap.wallpaperViewNodeId_, 1);
    ASSERT_EQ(rsRenderNodeMap.negativeScreenNodeId_, 1);
}

/**
 * @tc.name: ObtainScreenLockWindowNodeIdTest
 * @tc.desc: test results of ObtainScreenLockWindowNodeIdTest
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, ObtainScreenLockWindowNodeIdTest, TestSize.Level1)
{
    std::shared_ptr<RSSurfaceRenderNode> surfaceNode = nullptr;
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.ObtainScreenLockWindowNodeId(surfaceNode);
    NodeId id = 1;
    surfaceNode = std::make_shared<RSSurfaceRenderNode>(id);
    rsRenderNodeMap.ObtainScreenLockWindowNodeId(surfaceNode);
    ASSERT_EQ(rsRenderNodeMap.screenLockWindowNodeId_, 0);

    RSSurfaceRenderNodeConfig config = { .id = id, .surfaceWindowType = SurfaceWindowType::SCB_SCREEN_LOCK };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    rsRenderNodeMap.ObtainScreenLockWindowNodeId(node);
    ASSERT_EQ(rsRenderNodeMap.screenLockWindowNodeId_, 1);
}

/**
 * @tc.name: GetVisibleLeashWindowCountTest
 * @tc.desc: test results of GetVisibleLeashWindowCount
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, GetVisibleLeashWindowCountTest, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.GetVisibleLeashWindowCount();
    EXPECT_TRUE(rsRenderNodeMap.surfaceNodeMap_.empty());
    NodeId id = 1;
    auto rssurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(id);
    rsRenderNodeMap.surfaceNodeMap_[id] = rssurfaceRenderNode;
    rsRenderNodeMap.GetVisibleLeashWindowCount();
    EXPECT_FALSE(rsRenderNodeMap.surfaceNodeMap_.empty());
}

/**
 * @tc.name: UnregisterRenderNodeTest
 * @tc.desc: test results of UnregisterRenderNode
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, UnregisterRenderNodeTest, TestSize.Level1)
{
    RSRenderNodeMap rsRenderNodeMap;
    NodeId id = 0;
    rsRenderNodeMap.UnregisterRenderNode(id);
    auto rssurfaceRenderNode = std::make_shared<RSSurfaceRenderNode>(id);
    rsRenderNodeMap.surfaceNodeMap_[id] = rssurfaceRenderNode;
    rsRenderNodeMap.UnregisterRenderNode(id);
    rssurfaceRenderNode->name_ = "ShellAssistantAnco";
    rsRenderNodeMap.UnregisterRenderNode(id);
    EXPECT_TRUE(rsRenderNodeMap.renderNodeMap_.empty());
}

/**
 * @tc.name: RegisterRenderNode
 * @tc.desc: test results of RegisterRenderNode
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, RegisterRenderNode, TestSize.Level1)
{
    NodeId id = 1;
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.RegisterRenderNode(node);
    auto result = rsRenderNodeMap.RegisterRenderNode(node);
    EXPECT_FALSE(result);
}

/**
 * @tc.name: MoveRenderNodeMap
 * @tc.desc: test results of MoveRenderNodeMap
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, MoveRenderNodeMap, TestSize.Level1)
{
    NodeId id = 1;
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    auto subRenderNodeMap = std::make_shared<std::unordered_map<NodeId, std::shared_ptr<RSBaseRenderNode>>>();
    pid_t pid = 1;
    rsRenderNodeMap.MoveRenderNodeMap(subRenderNodeMap, pid);
    rsRenderNodeMap.renderNodeMap_[pid][id] = node;
    rsRenderNodeMap.MoveRenderNodeMap(subRenderNodeMap, pid);
    EXPECT_TRUE(true);
}

/*
 * @tc.name: FilterNodeByPid
 * @tc.desc: Test FilterNodeByPid
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, FilterNodeByPidImmediate, Level1)
{
    auto renderNodeMap = RSRenderNodeMap();
    auto displayId = 1;
    auto displayRenderNode = std::make_shared<RSScreenRenderNode>(displayId, 0, context);
    renderNodeMap.RegisterRenderNode(displayRenderNode);

    constexpr uint32_t bits = 32u;
    constexpr uint64_t nodeId = 1;
    constexpr uint64_t pid1 = 1;
    constexpr uint64_t pid2 = 2;

    auto registerNode = [&renderNodeMap](uint64_t pid, uint64_t nodeId) {
        auto renderNodeId = NodeId((pid << bits) | nodeId);
        auto renderNode = std::make_shared<RSRenderNode>(renderNodeId);
        renderNodeMap.RegisterRenderNode(renderNode);
    };

    registerNode(pid1, nodeId);
    registerNode(pid2, nodeId);

    EXPECT_EQ(renderNodeMap.GetSize(), 4);
    renderNodeMap.FilterNodeByPid(pid1, true);
    EXPECT_EQ(renderNodeMap.GetSize(), 3);
    renderNodeMap.FilterNodeByPid(pid2, true);
    EXPECT_EQ(renderNodeMap.GetSize(), 2);
}

/**
 * @tc.name: FilterNodeByPid
 * @tc.desc: test results of FilterNodeByPid
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, FilterNodeByPid, TestSize.Level1)
{
    NodeId id = 0;
    ScreenId screenId = 1;
    pid_t pid = ExtractPid(id);
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.FilterNodeByPid(1);

    rsRenderNodeMap.renderNodeMap_[pid][id] = node;
    rsRenderNodeMap.FilterNodeByPid(1);
    auto screenRenderNode = std::make_shared<RSScreenRenderNode>(id, screenId, context);
    rsRenderNodeMap.screenNodeMap_.emplace(id, screenRenderNode);
    rsRenderNodeMap.FilterNodeByPid(1);
    rsRenderNodeMap.renderNodeMap_.clear();
    rsRenderNodeMap.FilterNodeByPid(1);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: FilterNodeByPid
 * @tc.desc: test results of GetRenderNode
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, GetRenderNode, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.GetRenderNode(1);
    EXPECT_EQ(rsRenderNodeMap.GetRenderNode(1), nullptr);
}

/**
 * @tc.name: IsUIExtensionAuthorized001
 * @tc.desc: test results of IsUIExtensionAuthorized
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, IsUIExtensionAuthorized001, TestSize.Level1)
{
    NodeId id = 1;
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    EXPECT_NE(node, nullptr);
    RSRenderNodeMap rsRenderNodeMap;
    bool isUIExtensionAuthorized = rsRenderNodeMap.IsUIExtensionAuthorized(id, 1);
    EXPECT_FALSE(isUIExtensionAuthorized);
    bool isRegisterSuccess = rsRenderNodeMap.RegisterRenderNode(node);
    EXPECT_TRUE(isRegisterSuccess);
    isUIExtensionAuthorized = rsRenderNodeMap.IsUIExtensionAuthorized(id, 1);
    EXPECT_FALSE(isUIExtensionAuthorized);
    rsRenderNodeMap.UnregisterRenderNode(id);
    isUIExtensionAuthorized = rsRenderNodeMap.IsUIExtensionAuthorized(id, 1);
    EXPECT_FALSE(isUIExtensionAuthorized);
}

/**
 * @tc.name: GetAnimationFallbackNode
 * @tc.desc: test results of GetAnimationFallbackNode
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, GetAnimationFallbackNode, TestSize.Level1)
{
    NodeId id = 0;
    pid_t pid = ExtractPid(id);
    auto node = std::make_shared<OHOS::Rosen::RSRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.renderNodeMap_.clear();
    rsRenderNodeMap.GetAnimationFallbackNode();

    rsRenderNodeMap.renderNodeMap_[pid][id] = node;
    EXPECT_NE(rsRenderNodeMap.GetAnimationFallbackNode(), nullptr);
}

/**
 * @tc.name: IsUIExtensionAuthorized002
 * @tc.desc: test results of IsUIExtensionAuthorized
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, IsUIExtensionAuthorized002, TestSize.Level1)
{
    NodeId id = 1;
    RSSurfaceRenderNodeConfig config = { .id = id };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    EXPECT_NE(node, nullptr);
    RSRenderNodeMap rsRenderNodeMap;
    bool isRegisterSuccess = rsRenderNodeMap.RegisterRenderNode(node);
    EXPECT_TRUE(isRegisterSuccess);
    bool isUIExtensionAuthorized = rsRenderNodeMap.IsUIExtensionAuthorized(id, 1);
    EXPECT_FALSE(isUIExtensionAuthorized);
    rsRenderNodeMap.UnregisterRenderNode(id);
    isUIExtensionAuthorized = rsRenderNodeMap.IsUIExtensionAuthorized(id, 1);
    EXPECT_FALSE(isUIExtensionAuthorized);
}

/**
 * @tc.name: IsUIExtensionAuthorized004
 * @tc.desc: test results of IsUIExtensionAuthorized
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, IsUIExtensionAuthorized004, TestSize.Level1)
{
    constexpr pid_t hostPid = 1000;
    constexpr pid_t guestPid = 2000;
    NodeId id = (static_cast<NodeId>(hostPid) << 32) | 1;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    EXPECT_NE(node, nullptr);
    RSRenderNodeMap rsRenderNodeMap;
    bool isRegisterSuccess = rsRenderNodeMap.RegisterRenderNode(node);
    EXPECT_TRUE(isRegisterSuccess);
    // registration alone does not grant any authorization
    EXPECT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    EXPECT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(id), 0);
    EXPECT_TRUE(rsRenderNodeMap.AuthorizeUIExtensionPid(id, guestPid, true));
    EXPECT_TRUE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    EXPECT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(id), guestPid);
    rsRenderNodeMap.UnregisterRenderNode(id);
    EXPECT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    EXPECT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(id), 0);
}

/**
 * @tc.name: IsUIExtensionAuthorized003
 * @tc.desc: test results of IsUIExtensionAuthorized
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, IsUIExtensionAuthorized003, TestSize.Level1)
{
    constexpr pid_t hostPid = 1000;
    constexpr pid_t guestPid = 2000;
    NodeId id = (static_cast<NodeId>(hostPid) << 32) | 1;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = RSSurfaceNodeType::UI_EXTENSION_COMMON_NODE };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    EXPECT_NE(node, nullptr);
    RSRenderNodeMap rsRenderNodeMap;
    // pre-authorization before node registration must survive the registration
    EXPECT_TRUE(rsRenderNodeMap.AuthorizeUIExtensionPid(id, guestPid, true));
    bool isRegisterSuccess = rsRenderNodeMap.RegisterRenderNode(node);
    EXPECT_TRUE(isRegisterSuccess);
    EXPECT_TRUE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    EXPECT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(id), guestPid);
    EXPECT_TRUE(rsRenderNodeMap.RevokeUIExtensionPid(id, guestPid));
    EXPECT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    rsRenderNodeMap.UnregisterRenderNode(id);
    EXPECT_FALSE(rsRenderNodeMap.IsUIExtensionAuthorized(id, guestPid));
    EXPECT_EQ(rsRenderNodeMap.GetUIExtensionGuestPid(id), 0);
}

/**
 * @tc.name: AttachToDisplayTest
 * @tc.desc: test results of AttachToDisplay
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, AttachToDisplayTest, TestSize.Level1)
{
    NodeId id = 0;
    RSSurfaceRenderNodeConfig config = { .id = id, .nodeType = RSSurfaceNodeType::UI_EXTENSION_COMMON_NODE };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    EXPECT_NE(node, nullptr);
    ScreenId screenId = 1;
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.AttachToDisplay(node, screenId, false);
}

/**
 * @tc.name: RegisterNeedAttachedNodeTest
 * @tc.desc: test results of RegisterNeedAttachedNode
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, RegisterNeedAttachedNodeTest, TestSize.Level1)
{
    auto pid = getpid();
    uint32_t curId = 1;
    NodeId id = ((NodeId)pid << 32) | curId;
    auto node = std::make_shared<RSSurfaceRenderNode>(id);
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.RegisterNeedAttachedNode(node);
    EXPECT_FALSE(rsRenderNodeMap.needAttachedNode_.empty());
}

/**
 * @tc.name: FilterNodeByPid003
 * @tc.desc: test results of FilterNodeByPid
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, FilterNodeByPid003, TestSize.Level1)
{
    auto pid = getpid();
    uint32_t curId = 1;
    NodeId id = ((NodeId)pid << 32) | curId;

    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.FilterNodeByPid(1);
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(id, config);
    rsRenderNodeMap.logicalDisplayNodeMap_[id] = displayNode;
    rsRenderNodeMap.FilterNodeByPid(pid);
    EXPECT_FALSE(!rsRenderNodeMap.logicalDisplayNodeMap_.empty());
}

/**
 * @tc.name: AttachToDisplayTest002
 * @tc.desc: test results of AttachToDisplay
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, AttachToDisplayTest002, TestSize.Level1)
{
    auto pid = getpid();
    uint32_t curId = 1;
    NodeId id = ((NodeId)pid << 32) | curId;

    RSRenderNodeMap rsRenderNodeMap;
    RSDisplayNodeConfig config;
    auto displayNode = std::make_shared<RSLogicalDisplayRenderNode>(id, config);
    rsRenderNodeMap.logicalDisplayNodeMap_[id] = displayNode;
    RSSurfaceRenderNodeConfig surfaceRenderNodeconfig = { .id = 0,
        .nodeType = RSSurfaceNodeType::UI_EXTENSION_SECURE_NODE };
    auto node = std::make_shared<RSSurfaceRenderNode>(surfaceRenderNodeconfig);
    EXPECT_NE(node, nullptr);
    ScreenId screenId = 1;
    rsRenderNodeMap.AttachToDisplay(node, screenId, false);
}

/**
 * @tc.name: AttachToDisplayTest003
 * @tc.desc: test results of AttachToDisplay
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, AttachToDisplayTest003, TestSize.Level1)
{
    NodeId id = 1;
    RSSurfaceRenderNodeConfig config = { .id = id };
    auto node = std::make_shared<RSSurfaceRenderNode>(config);
    EXPECT_NE(node, nullptr);
    ScreenId screenId = 1;
    RSRenderNodeMap rsRenderNodeMap;
    rsRenderNodeMap.AttachToDisplay(node, screenId, true);
}

namespace {
constexpr uint32_t PID_SHIFT_BITS = 32u;
constexpr uint32_t LOCAL_ID_FIRST = 1u;
constexpr uint32_t LOCAL_ID_SECOND = 2u;
constexpr uint32_t LOCAL_ID_THIRD = 3u;
constexpr uint32_t LOCAL_ID_UNUSED = 99u;
constexpr size_t EXPECTED_PAIR_COUNT = 2u;

NodeId BuildTestNodeId(pid_t pid, uint32_t localId)
{
    return (static_cast<NodeId>(static_cast<uint32_t>(pid)) << PID_SHIFT_BITS) | localId;
}
} // namespace

/**
 * @tc.name: AuthorizeUIExtensionInvalidGuestAndRevokeTest
 * @tc.desc: Verify invalid guest pid rejection and mismatched revoke protection
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, AuthorizeUIExtensionInvalidGuestAndRevokeTest, TestSize.Level1)
{
    constexpr pid_t hostPid = 3001;
    constexpr pid_t guestPid = 3002;
    constexpr pid_t wrongGuestPid = 3003;
    const NodeId nodeId = BuildTestNodeId(hostPid, 1u);
    RSRenderNodeMap nodeMap;

    EXPECT_FALSE(nodeMap.AuthorizeUIExtensionPid(nodeId, 0, true));
    EXPECT_FALSE(nodeMap.AuthorizeUIExtensionPid(nodeId, -1, true));
    EXPECT_FALSE(nodeMap.AuthorizeUIExtensionPid(nodeId, hostPid, true));
    EXPECT_EQ(nodeMap.GetUIExtensionGuestPid(nodeId), 0);
    EXPECT_FALSE(nodeMap.RevokeUIExtensionPid(nodeId, guestPid));

    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(nodeId, guestPid, true));
    EXPECT_FALSE(nodeMap.RevokeUIExtensionPid(nodeId, wrongGuestPid));
    EXPECT_TRUE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));

    EXPECT_TRUE(nodeMap.RevokeUIExtensionPid(nodeId, guestPid));
    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(nodeId, guestPid));
    EXPECT_EQ(nodeMap.GetUIExtensionGuestPid(nodeId), 0);
}

/**
 * @tc.name: AuthorizeUIExtensionReauthorizeAndQuotaTest
 * @tc.desc: Verify re-authorization does not inflate quota and per-host limit enforcement
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, AuthorizeUIExtensionReauthorizeAndQuotaTest, TestSize.Level1)
{
    constexpr pid_t hostPid = 3100;
    constexpr pid_t guestPidA = 3101;
    constexpr pid_t guestPidB = 3102;
    constexpr uint32_t maxQuota = 500u;
    RSRenderNodeMap nodeMap;

    for (uint32_t idx = 1u; idx <= maxQuota; ++idx) {
        EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(BuildTestNodeId(hostPid, idx), guestPidA, true));
    }

    const NodeId firstId = BuildTestNodeId(hostPid, 1u);
    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(firstId, guestPidB, true));
    EXPECT_EQ(nodeMap.GetUIExtensionGuestPid(firstId), guestPidB);

    const NodeId overflowId = BuildTestNodeId(hostPid, maxQuota + 1u);
    EXPECT_FALSE(nodeMap.AuthorizeUIExtensionPid(overflowId, guestPidA, true));
    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(overflowId, guestPidA, false));

    EXPECT_TRUE(nodeMap.RevokeUIExtensionPid(firstId, guestPidB));
    EXPECT_TRUE(nodeMap.RevokeUIExtensionPid(overflowId, guestPidA));
    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(BuildTestNodeId(hostPid, maxQuota + LOCAL_ID_SECOND), guestPidA, true));
}

/**
 * @tc.name: FilterNodeByPidRecyclesUIExtensionAuthTest
 * @tc.desc: Verify FilterNodeByPid recycles both host-owned and guest-role authorizations
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, FilterNodeByPidRecyclesUIExtensionAuthTest, TestSize.Level1)
{
    constexpr pid_t dyingPid = 3201;
    constexpr pid_t otherHostPid = 3202;
    constexpr pid_t survivingGuestPid = 3203;
    const NodeId ownedByDying = BuildTestNodeId(dyingPid, LOCAL_ID_FIRST);
    const NodeId guestIsDying = BuildTestNodeId(otherHostPid, LOCAL_ID_FIRST);
    const NodeId unrelatedNode = BuildTestNodeId(otherHostPid, LOCAL_ID_SECOND);
    RSRenderNodeMap nodeMap;

    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(ownedByDying, survivingGuestPid, true));
    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(guestIsDying, dyingPid, true));
    EXPECT_TRUE(nodeMap.AuthorizeUIExtensionPid(unrelatedNode, survivingGuestPid, true));

    nodeMap.FilterNodeByPid(dyingPid, true);

    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(ownedByDying, survivingGuestPid));
    EXPECT_FALSE(nodeMap.IsUIExtensionAuthorized(guestIsDying, dyingPid));
    EXPECT_TRUE(nodeMap.IsUIExtensionAuthorized(unrelatedNode, survivingGuestPid));
}

/**
 * @tc.name: PendingUIBufferSkippedConditionsTest
 * @tc.desc: Verify AddPendingUIBufferEntry skips orphan, single-child and same-token siblings
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, PendingUIBufferSkippedConditionsTest, TestSize.Level1)
{
    constexpr pid_t pid = 3300;
    constexpr uint64_t sharedToken = 777u;
    const NodeId leashId = BuildTestNodeId(pid, LOCAL_ID_FIRST);
    const NodeId appIdA = BuildTestNodeId(pid, LOCAL_ID_SECOND);
    const NodeId appIdB = BuildTestNodeId(pid, LOCAL_ID_THIRD);
    auto leash = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = leashId, .nodeType = RSSurfaceNodeType::LEASH_WINDOW_NODE });
    auto appA = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = appIdA, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE });
    auto appB = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = appIdB, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE });
    appA->SetUIContextToken(sharedToken);
    appB->SetUIContextToken(sharedToken);

    RSRenderNodeMap nodeMap;
    nodeMap.AddPendingUIBufferEntry(appA);
    EXPECT_FALSE(nodeMap.HasPendingUIBufferEntry(appIdA));
    EXPECT_EQ(nodeMap.GetPendingUIBufferLeashId(appIdA), INVALID_NODEID);

    leash->AddChild(appA);
    nodeMap.AddPendingUIBufferEntry(appA);
    EXPECT_FALSE(nodeMap.HasPendingUIBufferEntry(appIdA));

    leash->AddChild(appB);
    nodeMap.AddPendingUIBufferEntry(appA);
    EXPECT_FALSE(nodeMap.HasPendingUIBufferEntry(appIdA));
    EXPECT_FALSE(nodeMap.HasPendingUIBufferEntry(appIdB));
}

/**
 * @tc.name: PendingUIBufferDiffTokenSiblingsTest
 * @tc.desc: Verify AddPendingUIBufferEntry records different-token siblings and supports removal
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, PendingUIBufferDiffTokenSiblingsTest, TestSize.Level1)
{
    constexpr pid_t pid = 3400;
    constexpr uint64_t tokenA = 101u;
    constexpr uint64_t tokenB = 202u;
    const NodeId leashId = BuildTestNodeId(pid, LOCAL_ID_FIRST);
    const NodeId appIdA = BuildTestNodeId(pid, LOCAL_ID_SECOND);
    const NodeId appIdB = BuildTestNodeId(pid, LOCAL_ID_THIRD);
    auto leash = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = leashId, .nodeType = RSSurfaceNodeType::LEASH_WINDOW_NODE });
    auto appA = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = appIdA, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE });
    auto appB = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = appIdB, .nodeType = RSSurfaceNodeType::APP_WINDOW_NODE });
    appA->SetUIContextToken(tokenA);
    appB->SetUIContextToken(tokenB);
    leash->AddChild(appA);
    leash->AddChild(appB);

    RSRenderNodeMap nodeMap;
    nodeMap.AddPendingUIBufferEntry(appA);
    nodeMap.AddPendingUIBufferEntry(appA);
    EXPECT_TRUE(nodeMap.HasPendingUIBufferEntry(appIdA));
    EXPECT_TRUE(nodeMap.HasPendingUIBufferEntry(appIdB));
    EXPECT_EQ(nodeMap.GetPendingUIBufferLeashId(appIdA), leashId);
    EXPECT_EQ(nodeMap.GetPendingUIBufferLeashId(appIdB), leashId);

    auto pending = nodeMap.GetPendingUIBufferAppWindowsByLeashId(leashId);
    EXPECT_EQ(pending.size(), EXPECTED_PAIR_COUNT);
    EXPECT_NE(std::find(pending.begin(), pending.end(), appIdA), pending.end());
    EXPECT_NE(std::find(pending.begin(), pending.end(), appIdB), pending.end());

    nodeMap.RemovePendingUIBufferEntry(appIdA);
    EXPECT_FALSE(nodeMap.HasPendingUIBufferEntry(appIdA));
    EXPECT_EQ(nodeMap.GetPendingUIBufferAppWindowsByLeashId(leashId).size(), 1u);
    EXPECT_TRUE(nodeMap.GetPendingUIBufferAppWindowsByLeashId(BuildTestNodeId(pid, LOCAL_ID_UNUSED)).empty());
}

/**
 * @tc.name: SurfaceHandlerRegisterGetAndPidCleanupTest
 * @tc.desc: Verify RegisterSurfaceHandler, GetSurfaceHandler unregister flag and pid cleanup
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, SurfaceHandlerRegisterGetAndPidCleanupTest, TestSize.Level1)
{
    constexpr pid_t pidA = 3501;
    constexpr pid_t pidB = 3502;
    const NodeId idA1 = BuildTestNodeId(pidA, LOCAL_ID_FIRST);
    const NodeId idA2 = BuildTestNodeId(pidA, LOCAL_ID_SECOND);
    const NodeId idB1 = BuildTestNodeId(pidB, LOCAL_ID_FIRST);
    auto handlerA1 = std::make_shared<RSSurfaceHandler>(idA1);
    auto handlerA2 = std::make_shared<RSSurfaceHandler>(idA2);
    auto handlerB1 = std::make_shared<RSSurfaceHandler>(idB1);

    RSRenderNodeMap nodeMap;
    EXPECT_EQ(nodeMap.GetSurfaceHandler(idA1, false), nullptr);

    nodeMap.RegisterSurfaceHandler(idA1, handlerA1);
    nodeMap.RegisterSurfaceHandler(idA2, handlerA2);
    nodeMap.RegisterSurfaceHandler(idB1, handlerB1);

    EXPECT_EQ(nodeMap.GetSurfaceHandler(idA1, false), handlerA1);
    EXPECT_EQ(nodeMap.GetSurfaceHandler(idA1, true), handlerA1);
    EXPECT_EQ(nodeMap.GetSurfaceHandler(idA1, false), nullptr);

    nodeMap.UnregisterSurfaceHandlerByPid(pidA);
    EXPECT_EQ(nodeMap.GetSurfaceHandler(idA2, false), nullptr);
    EXPECT_EQ(nodeMap.GetSurfaceHandler(idB1, false), handlerB1);
}

/**
 * @tc.name: TraverseSurfaceNodesBreakOnConditionTest
 * @tc.desc: Verify TraverseSurfaceNodesBreakOnCondition early stop and full traversal
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, TraverseSurfaceNodesBreakOnConditionTest, TestSize.Level1)
{
    constexpr pid_t pidA = 3601;
    constexpr pid_t pidB = 3602;
    constexpr pid_t missingPid = 3699;
    constexpr uint64_t expectedSurfaceCount = 3u;
    RSRenderNodeMap nodeMap;

    EXPECT_TRUE(nodeMap.RegisterRenderNode(
        std::make_shared<RSSurfaceRenderNode>(BuildTestNodeId(pidA, LOCAL_ID_FIRST))));
    EXPECT_TRUE(nodeMap.RegisterRenderNode(
        std::make_shared<RSSurfaceRenderNode>(BuildTestNodeId(pidA, LOCAL_ID_SECOND))));
    EXPECT_TRUE(nodeMap.RegisterRenderNode(
        std::make_shared<RSSurfaceRenderNode>(BuildTestNodeId(pidB, LOCAL_ID_FIRST))));
    EXPECT_EQ(nodeMap.GetSurfaceNodeMapSize(), expectedSurfaceCount);
    EXPECT_TRUE(nodeMap.ContainPid(pidA));
    EXPECT_TRUE(nodeMap.ContainPid(pidB));
    EXPECT_FALSE(nodeMap.ContainPid(missingPid));

    size_t stopEarlyCount = 0u;
    nodeMap.TraverseSurfaceNodesBreakOnCondition([&stopEarlyCount](const auto&) {
        ++stopEarlyCount;
        return true;
    });
    EXPECT_EQ(stopEarlyCount, 1u);

    size_t visitAllCount = 0u;
    nodeMap.TraverseSurfaceNodesBreakOnCondition([&visitAllCount](const auto&) {
        ++visitAllCount;
        return false;
    });
    EXPECT_EQ(visitAllCount, expectedSurfaceCount);
}

/**
 * @tc.name: ResidentProcessNodeLifecycleTest
 * @tc.desc: Verify resident surface node tracking on register and unregister
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, ResidentProcessNodeLifecycleTest, TestSize.Level1)
{
    constexpr pid_t normalPid = 3701;
    constexpr pid_t residentPid = 3702;
    const NodeId normalId = BuildTestNodeId(normalPid, LOCAL_ID_FIRST);
    const NodeId desktopId = BuildTestNodeId(residentPid, LOCAL_ID_FIRST);
    const NodeId dropdownId = BuildTestNodeId(residentPid, LOCAL_ID_SECOND);
    auto normalNode = std::make_shared<RSSurfaceRenderNode>(RSSurfaceRenderNodeConfig { .id = normalId });
    auto desktopNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = desktopId, .surfaceWindowType = SurfaceWindowType::SCB_DESKTOP });
    auto dropdownNode = std::make_shared<RSSurfaceRenderNode>(
        RSSurfaceRenderNodeConfig { .id = dropdownId, .surfaceWindowType = SurfaceWindowType::SCB_DROPDOWN_PANEL });

    RSRenderNodeMap nodeMap;
    EXPECT_TRUE(nodeMap.RegisterRenderNode(normalNode));
    EXPECT_FALSE(nodeMap.IsResidentProcessNode(normalId));
    EXPECT_TRUE(nodeMap.GetResidentSurfaceNodeMap().empty());

    EXPECT_TRUE(nodeMap.RegisterRenderNode(desktopNode));
    EXPECT_TRUE(nodeMap.RegisterRenderNode(dropdownNode));
    EXPECT_TRUE(nodeMap.IsResidentProcessNode(BuildTestNodeId(residentPid, LOCAL_ID_UNUSED)));
    EXPECT_EQ(nodeMap.GetResidentSurfaceNodeMap().size(), EXPECTED_PAIR_COUNT);
    EXPECT_EQ(nodeMap.GetEntryViewNodeId(), desktopId);

    nodeMap.UnregisterRenderNode(desktopId);
    nodeMap.UnregisterRenderNode(dropdownId);
    EXPECT_TRUE(nodeMap.GetResidentSurfaceNodeMap().empty());
    EXPECT_FALSE(nodeMap.IsResidentProcessNode(desktopId));
}

/**
 * @tc.name: UnTreeNodeRegisterAndFilterByPidTest
 * @tc.desc: Verify RegisterUnTreeNode, UnRegisterUnTreeNode and pid cleanup
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, UnTreeNodeRegisterAndFilterByPidTest, TestSize.Level1)
{
    constexpr pid_t pidA = 3801;
    constexpr pid_t pidB = 3802;
    const NodeId idA = BuildTestNodeId(pidA, 1u);
    const NodeId idB = BuildTestNodeId(pidB, 1u);
    RSRenderNodeMap nodeMap;

    EXPECT_FALSE(nodeMap.UnRegisterUnTreeNode(idA));
    nodeMap.RegisterUnTreeNode(idA);
    nodeMap.RegisterUnTreeNode(idB);
    EXPECT_TRUE(nodeMap.UnRegisterUnTreeNode(idA));
    EXPECT_FALSE(nodeMap.UnRegisterUnTreeNode(idA));

    nodeMap.RegisterUnTreeNode(idA);
    nodeMap.FilterNodeByPid(pidA, true);
    EXPECT_FALSE(nodeMap.UnRegisterUnTreeNode(idA));
    EXPECT_TRUE(nodeMap.UnRegisterUnTreeNode(idB));
}

/**
 * @tc.name: TypedGetRenderNodeAndTraversalByPidTest
 * @tc.desc: Verify typed GetRenderNode mismatch handling, TraversalNodesByPid and null MoveRenderNodeMap
 * @tc.type: FUNC
 * @tc.require: 22738
 */
HWTEST_F(RenderNodeMapTest, TypedGetRenderNodeAndTraversalByPidTest, TestSize.Level1)
{
    constexpr pid_t pidA = 3901;
    constexpr pid_t pidB = 3902;
    constexpr pid_t unknownPid = 3999;
    const NodeId baseNodeId = BuildTestNodeId(pidA, LOCAL_ID_FIRST);
    const NodeId surfaceId = BuildTestNodeId(pidB, LOCAL_ID_FIRST);
    RSRenderNodeMap nodeMap;

    EXPECT_TRUE(nodeMap.RegisterRenderNode(std::make_shared<RSRenderNode>(baseNodeId)));
    EXPECT_TRUE(nodeMap.RegisterRenderNode(std::make_shared<RSSurfaceRenderNode>(surfaceId)));

    EXPECT_NE(nodeMap.GetRenderNode<RSRenderNode>(baseNodeId), nullptr);
    EXPECT_EQ(nodeMap.GetRenderNode<RSSurfaceRenderNode>(baseNodeId), nullptr);
    EXPECT_NE(nodeMap.GetRenderNode<RSSurfaceRenderNode>(surfaceId), nullptr);

    size_t pidACount = 0u;
    nodeMap.TraversalNodesByPid(pidA, [&pidACount](const auto&) { ++pidACount; });
    EXPECT_EQ(pidACount, 1u);

    size_t unknownCount = 0u;
    nodeMap.TraversalNodesByPid(unknownPid, [&unknownCount](const auto&) { ++unknownCount; });
    EXPECT_EQ(unknownCount, 0u);

    nodeMap.MoveRenderNodeMap(nullptr, pidA);
    EXPECT_NE(nodeMap.GetRenderNode<RSRenderNode>(baseNodeId), nullptr);
}
} // namespace OHOS::Rosen
