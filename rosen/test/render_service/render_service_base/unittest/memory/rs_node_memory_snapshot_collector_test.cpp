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

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>

#include "memory/rs_node_memory_info.h"
#include "memory/rs_node_memory_snapshot_collector.h"
#include "pipeline/rs_render_node.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class RSNodeMemorySnapshotCollectorTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

protected:
    // Count info nodes that carry real data (nodeId != 0).
    static uint32_t CountRealNodes(const RSNodeMemoryInfo& info)
    {
        uint32_t count = (info.nodeId != 0) ? 1 : 0;
        for (const auto& child : info.children) {
            count += CountRealNodes(child);
        }
        return count;
    }
};

void RSNodeMemorySnapshotCollectorTest::SetUpTestCase() {}
void RSNodeMemorySnapshotCollectorTest::TearDownTestCase() {}
void RSNodeMemorySnapshotCollectorTest::SetUp() {}
void RSNodeMemorySnapshotCollectorTest::TearDown() {}

/**
 * @tc.name: Collect_NullRoot_ReturnsEmptyInfo
 * @tc.desc: Collect with a null root returns a default-constructed info (all zero).
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_NullRoot_ReturnsEmptyInfo, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    std::shared_ptr<RSRenderNode> nullRoot = nullptr;

    auto info = collector.Collect(nullRoot, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    EXPECT_EQ(info.nodeId, 0u);
    EXPECT_EQ(info.childCount, 0u);
    EXPECT_TRUE(info.children.empty());
    EXPECT_EQ(info.subtreeTotalSize, 0u);
    EXPECT_EQ(info.GetSelfTotal(), 0u);
}

/**
 * @tc.name: Collect_SelfOnly_NoChildren
 * @tc.desc: SELF_ONLY collects only the root; children empty and subtreeTotalSize == GetSelfTotal().
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_SelfOnly_NoChildren, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(100);
    root->SetNodeName("selfOnlyRoot");
    auto child = std::make_shared<RSRenderNode>(101);
    root->AddChild(child);

    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);

    EXPECT_EQ(info.nodeId, 100u);
    EXPECT_EQ(info.nodeName, "selfOnlyRoot");
    EXPECT_EQ(info.childCount, 0u);
    EXPECT_TRUE(info.children.empty());
    EXPECT_EQ(info.subtreeTotalSize, info.GetSelfTotal());
    EXPECT_GT(info.structSize, 0u);
}

/**
 * @tc.name: Collect_Subtree_AggregatesChildren
 * @tc.desc: SUBTREE collects root plus descendants; childCount and subtreeTotalSize accumulate.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_Subtree_AggregatesChildren, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(200);
    auto childA = std::make_shared<RSRenderNode>(201);
    auto childB = std::make_shared<RSRenderNode>(202);
    auto grandChild = std::make_shared<RSRenderNode>(203);
    root->AddChild(childA);
    root->AddChild(childB);
    childA->AddChild(grandChild);

    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    ASSERT_EQ(info.childCount, 2u);
    ASSERT_EQ(info.children.size(), 2u);
    // Root subtree total must fold in every descendant's self total.
    size_t expected = info.GetSelfTotal();
    for (const auto& child : info.children) {
        expected += child.subtreeTotalSize;
    }
    EXPECT_EQ(info.subtreeTotalSize, expected);
    EXPECT_EQ(CountRealNodes(info), 4u);
    // childA has the grand child.
    EXPECT_EQ(info.children[0].childCount, 1u);
    EXPECT_EQ(info.children[0].children[0].nodeId, 203u);
}

/**
 * @tc.name: Collect_WithPointers_CollectsSubtree
 * @tc.desc: WITH_POINTERS dimension follows the same recursive path as SUBTREE.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_WithPointers_CollectsSubtree, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(300);
    auto child = std::make_shared<RSRenderNode>(301);
    root->AddChild(child);

    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::WITH_POINTERS);

    EXPECT_EQ(info.childCount, 1u);
    EXPECT_EQ(CountRealNodes(info), 2u);
    // With one child present the subtree total must strictly exceed the root's own total.
    EXPECT_GT(info.subtreeTotalSize, info.GetSelfTotal());
    EXPECT_EQ(info.subtreeTotalSize, info.GetSelfTotal() + info.children[0].GetSelfTotal());
}

/**
 * @tc.name: Collect_ExpiredChildWeakPtr_Skipped
 * @tc.desc: A child whose shared_ptr was released (weak_ptr expired) is skipped, not counted.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_ExpiredChildWeakPtr_Skipped, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(400);
    {
        auto transientChild = std::make_shared<RSRenderNode>(401);
        root->AddChild(transientChild);
    } // transientChild released -> weak_ptr in children_ expires

    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    EXPECT_EQ(info.childCount, 0u);
    EXPECT_TRUE(info.children.empty());
    EXPECT_EQ(info.subtreeTotalSize, info.GetSelfTotal());
}

/**
 * @tc.name: Collect_MaxDepthGuard_BoundsRecursion
 * @tc.desc: A chain deeper than MAX_DEPTH is cut off at the depth limit without crashing.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_MaxDepthGuard_BoundsRecursion, TestSize.Level1)
{
    constexpr int32_t maxDepth = 256; // mirrors RSNodeMemorySnapshotCollector::MAX_DEPTH
    constexpr int32_t chainLen = 300;
    RSNodeMemorySnapshotCollector collector;

    // children_ holds weak_ptr, so every chain node must be kept alive here.
    std::vector<std::shared_ptr<RSRenderNode>> keepAlive;
    keepAlive.reserve(chainLen);
    auto root = std::make_shared<RSRenderNode>(500);
    keepAlive.push_back(root);
    auto current = root;
    for (int32_t i = 1; i < chainLen; i++) {
        auto next = std::make_shared<RSRenderNode>(static_cast<NodeId>(500 + i));
        current->AddChild(next);
        keepAlive.push_back(next);
        current = next;
    }

    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    // Exactly MAX_DEPTH real nodes are collected; deeper nodes are cut off.
    EXPECT_EQ(CountRealNodes(info), static_cast<uint32_t>(maxDepth));
}

/**
 * @tc.name: FormatAsText_ContainsHeaderAndFields
 * @tc.desc: FormatAsText emits the header, target line and per-dimension fields.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_ContainsHeaderAndFields, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(600);
    root->SetNodeName("textRoot");
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);

    std::string out = collector.FormatAsText(info);

    EXPECT_NE(out.find("=== RS Node Memory Snapshot ==="), std::string::npos);
    EXPECT_NE(out.find("NodeId=600"), std::string::npos);
    EXPECT_NE(out.find("\"textRoot\""), std::string::npos);
    EXPECT_NE(out.find("StructSize:"), std::string::npos);
    EXPECT_NE(out.find("SelfTotal:"), std::string::npos);
    // A real node has a non-zero address, so the zero-address form must NOT appear.
    EXPECT_EQ(out.find("addr=0x0  inTree="), std::string::npos);
    EXPECT_NE(out.find("addr=0x"), std::string::npos);
}

/**
 * @tc.name: FormatAsText_DimensionHolderAnnotations
 * @tc.desc: Every per-node dimension line carries a "<- holder" annotation naming the backing member.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_DimensionHolderAnnotations, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(601);
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);

    std::string out = collector.FormatAsText(info);

    EXPECT_NE(out.find("StructSize:"), std::string::npos);
    EXPECT_NE(out.find("<- node object itself"), std::string::npos);
    EXPECT_NE(out.find("<- modifiersNG_"), std::string::npos);
    EXPECT_NE(out.find("<- renderProperties_"), std::string::npos);
    EXPECT_NE(out.find("<- drawableVec_ + renderDrawable_"), std::string::npos);
    EXPECT_NE(out.find("<- animationManager_"), std::string::npos);
    EXPECT_NE(out.find("<- children_ modifiersNG_"), std::string::npos);
    EXPECT_NE(out.find("<- sharedTransitionParam_"), std::string::npos);
    EXPECT_NE(out.find("stagingRenderParams_"), std::string::npos);
}

/**
 * @tc.name: FormatAsText_ZeroAddrBranch
 * @tc.desc: An empty info has a zero address; AddrToHex renders it as "0".
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_ZeroAddrBranch, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    RSNodeMemoryInfo emptyInfo;

    std::string out = collector.FormatAsText(emptyInfo);

    EXPECT_NE(out.find("addr=0x0"), std::string::npos);
    EXPECT_NE(out.find("id=0"), std::string::npos);
}

/**
 * @tc.name: FormatAsJson_ValidStructure
 * @tc.desc: FormatAsJson wraps output in braces and contains "nodeId" and "subtreeTotal".
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsJson_ValidStructure, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(700);
    auto child = std::make_shared<RSRenderNode>(701);
    root->AddChild(child);
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    std::string out = collector.FormatAsJson(info);

    ASSERT_FALSE(out.empty());
    EXPECT_EQ(out.front(), '{');
    EXPECT_NE(out.find("\"nodeId\": 700"), std::string::npos);
    EXPECT_NE(out.find("\"children\":"), std::string::npos);
    EXPECT_NE(out.find("\"subtreeTotal\":"), std::string::npos);
    // A real node has a non-zero address, so the zero-address form must NOT appear.
    EXPECT_EQ(out.find("\"nodeAddr\": \"0\""), std::string::npos);
}

/**
 * @tc.name: FormatAsJson_ZeroAddrBranch
 * @tc.desc: An empty info renders nodeAddr as the string "0" (AddrToHex zero branch).
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsJson_ZeroAddrBranch, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    RSNodeMemoryInfo emptyInfo;

    std::string out = collector.FormatAsJson(emptyInfo);

    EXPECT_EQ(out.front(), '{');
    EXPECT_NE(out.find("\"nodeAddr\": \"0\""), std::string::npos);
    EXPECT_NE(out.find("\"propertiesAddr\": \"0\""), std::string::npos);
}

/**
 * @tc.name: GetSelfTotal_SumsDimensions
 * @tc.desc: GetSelfTotal equals the sum of all self-memory dimensions.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, GetSelfTotal_SumsDimensions, TestSize.Level1)
{
    RSNodeMemoryInfo info;
    info.structSize = 10;
    info.modifiersSize = 20;
    info.propertiesSize = 30;
    info.drawableSize = 40;
    info.animationSize = 50;
    info.containerOverhead = 60;
    info.miscPtrSize = 70;

    EXPECT_EQ(info.GetSelfTotal(), 280u);
}

/**
 * @tc.name: FormatAsText_FullyPopulatedDetails
 * @tc.desc: A synthetic info with every detail sub-struct populated exercises all detail branches
 *           (modifiers/properties/drawable details, pointer details, child recursion, addresses).
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_FullyPopulatedDetails, TestSize.Level1)
{
    RSNodeMemorySnapshotCollector collector;
    RSNodeMemoryInfo info;
    info.nodeId = 800;
    info.nodeType = "CANVAS_NODE";
    info.nodeName = "detailNode";
    info.nodeAddr = 0x1234;
    info.inTree = true;
    info.structSize = 100;
    info.modifiersSize = 10;
    info.propertiesSize = 20;
    info.drawableSize = 30;
    info.animationSize = 40;
    info.animationManagerAddr = 0xABCD;
    info.containerOverhead = 5;
    info.miscPtrSize = 6;
    info.propertiesAddr = 0x100;
    info.drawableVecAddr = 0x200;
    info.renderDrawableAddr = 0x300;
    info.modifiersDetail.totalSize = 10;
    info.modifiersDetail.modifierDetails.push_back({ "BOUNDS", 10, 0x11 });
    info.propertiesDetail.totalSize = 20;
    info.propertiesDetail.memberDetails.push_back({ "border_", "shared_ptr", 8, 0x22, true });
    info.drawableDetail.totalSize = 30;
    info.drawableDetail.drawableDetails.push_back(
        { "Slot[1]", "RSDrawable", "drawableVec_", 16, 0, 16, 0x33 });
    info.pointerDetails.push_back({ "nodeName_", "unique_ptr", 32, 0x44, false });
    info.childCount = 1;
    RSNodeMemoryInfo child;
    child.nodeId = 801;
    child.nodeType = "RS_NODE";
    info.children.push_back(child);
    info.subtreeTotalSize = info.GetSelfTotal();

    std::string text = collector.FormatAsText(info);
    std::string json = collector.FormatAsJson(info);

    EXPECT_NE(text.find("[ModifiersDetail] count=1"), std::string::npos);
    EXPECT_NE(text.find("[PropertiesDetail] struct="), std::string::npos);
    EXPECT_NE(text.find("[DrawableDetail] containerOverhead="), std::string::npos);
    EXPECT_NE(text.find("[MiscPtrDetails]"), std::string::npos);
    EXPECT_NE(text.find("inTree=true"), std::string::npos);
    EXPECT_NE(text.find("ChildCount: 1"), std::string::npos);
    EXPECT_NE(text.find("SubtreeTotal:"), std::string::npos);
    EXPECT_NE(text.find("addr=0xabcd"), std::string::npos);
    EXPECT_NE(json.find("\"modifierCount\": 1"), std::string::npos);
    EXPECT_NE(json.find("\"drawableCount\": 1"), std::string::npos);
    EXPECT_NE(json.find("\"children\":"), std::string::npos);
}

namespace {
// Child that reports an active leaving transition, so the production
// RemoveChild path keeps it in the parent's disappearingChildren_ list.
class DisappearingChildNode : public RSRenderNode {
public:
    explicit DisappearingChildNode(NodeId id) : RSRenderNode(id) {}

    bool HasDisappearingTransition(bool recursive) const override
    {
        return true;
    }
};

// Builds a parent holding one disappearing child via the production
// RemoveChild leaving-transition path (AddChild then RemoveChild with
// skipTransition == false). The parent keeps the child shared_ptr alive.
std::shared_ptr<RSRenderNode> MakeParentWithDisappearingChild(NodeId parentId, NodeId childId)
{
    auto parent = std::make_shared<RSRenderNode>(parentId);
    std::shared_ptr<RSRenderNode> child = std::make_shared<DisappearingChildNode>(childId);
    parent->AddChild(child);
    parent->RemoveChild(child);
    return parent;
}
} // namespace

/**
 * @tc.name: FormatAsText_DisappearingChildrenAnnotated
 * @tc.desc: A node with a disappearing child prints count and child id in the text summary.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_DisappearingChildrenAnnotated, TestSize.Level1)
{
    constexpr NodeId parentId = 900;
    constexpr NodeId childId = 901;
    RSNodeMemorySnapshotCollector collector;
    auto root = MakeParentWithDisappearingChild(parentId, childId);
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);

    std::string out = collector.FormatAsText(info);

    EXPECT_NE(out.find("DisappearingChildren: count=1"), std::string::npos);
    EXPECT_NE(out.find("ids=" + std::to_string(childId)), std::string::npos);
}

/**
 * @tc.name: FormatAsText_NoDisappearingChildren_OmitsLine
 * @tc.desc: Nodes without disappearing children do not print the DisappearingChildren line.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_NoDisappearingChildren_OmitsLine, TestSize.Level1)
{
    constexpr NodeId parentId = 910;
    constexpr NodeId childId = 911;
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(parentId);
    auto child = std::make_shared<RSRenderNode>(childId);
    root->AddChild(child);
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);

    std::string out = collector.FormatAsText(info);

    EXPECT_NE(out.find("[Node]"), std::string::npos);
    EXPECT_EQ(out.find("DisappearingChildren:"), std::string::npos);
}

/**
 * @tc.name: FormatAsJson_DisappearingChildrenIds
 * @tc.desc: JSON output carries the disappearingChildrenIds array only when it is non-empty.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsJson_DisappearingChildrenIds, TestSize.Level1)
{
    constexpr NodeId parentId = 920;
    constexpr NodeId childId = 921;
    constexpr NodeId plainId = 922;
    RSNodeMemorySnapshotCollector collector;
    auto root = MakeParentWithDisappearingChild(parentId, childId);
    auto withChildInfo = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);
    auto plain = std::make_shared<RSRenderNode>(plainId);
    auto plainInfo = collector.Collect(plain, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);

    std::string withChildJson = collector.FormatAsJson(withChildInfo);
    std::string plainJson = collector.FormatAsJson(plainInfo);

    EXPECT_NE(withChildJson.find("\"disappearingChildrenIds\": [" + std::to_string(childId) + "]"),
        std::string::npos);
    EXPECT_EQ(plainJson.find("\"disappearingChildrenIds\""), std::string::npos);
}

/**
 * @tc.name: FormatAsText_DrawableDetailHolderAndTypeAnnotated
 * @tc.desc: Drawable detail lines carry type= and holder= annotations for both holders.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, FormatAsText_DrawableDetailHolderAndTypeAnnotated, TestSize.Level1)
{
    constexpr size_t slotStructSize = 64;
    constexpr size_t adapterStructSize = 128;
    constexpr uintptr_t slotAddr = 0x33;
    constexpr uintptr_t adapterAddr = 0x44;
    RSNodeMemorySnapshotCollector collector;
    RSNodeMemoryInfo info;
    info.nodeId = 930;
    info.nodeType = "RS_NODE";
    info.drawableDetail.totalSize = slotStructSize + adapterStructSize;
    info.drawableDetail.drawableDetails.push_back({ "BACKGROUND_COLOR[15]", "RSDrawable", "drawableVec_",
        slotStructSize, 0, slotStructSize, slotAddr });
    info.drawableDetail.drawableDetails.push_back({ "RenderDrawableAdapter", "RSRenderNodeDrawableAdapter",
        "renderDrawable_", adapterStructSize, 0, adapterStructSize, adapterAddr });

    std::string out = collector.FormatAsText(info);

    EXPECT_NE(out.find("BACKGROUND_COLOR[15]  type=RSDrawable  holder=drawableVec_"), std::string::npos);
    EXPECT_NE(out.find("RenderDrawableAdapter  type=RSRenderNodeDrawableAdapter  holder=renderDrawable_"),
        std::string::npos);
    EXPECT_NE(out.find("type=RSDrawable"), std::string::npos);
    EXPECT_NE(out.find("holder=drawableVec_"), std::string::npos);
}

/**
 * @tc.name: Collect_ZeroIdChild_Skipped
 * @tc.desc: A child whose collected nodeId is 0 is not attached to the tree (children empty, childCount 0).
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNodeMemorySnapshotCollectorTest, Collect_ZeroIdChild_Skipped, TestSize.Level1)
{
    constexpr NodeId parentId = 1000;
    constexpr NodeId zeroChildId = 0;
    RSNodeMemorySnapshotCollector collector;
    auto root = std::make_shared<RSRenderNode>(parentId);
    auto zeroChild = std::make_shared<RSRenderNode>(zeroChildId);
    root->AddChild(zeroChild);
    ASSERT_EQ(root->GetChildrenList().size(), 1u);
 
    auto info = collector.Collect(root, RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE);
 
    EXPECT_EQ(info.nodeId, parentId);
    EXPECT_EQ(info.childCount, 0u);
    EXPECT_TRUE(info.children.empty());
    EXPECT_EQ(info.subtreeTotalSize, info.GetSelfTotal());
}
} // namespace Rosen
} // namespace OHOS
