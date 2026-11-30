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

#include "drawable/rs_render_node_shadow_drawable.h"
#include "pipeline/rs_render_node_allocator.h"
#include "pipeline/rs_render_node_gc.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace {
constexpr pid_t BACKGROUND_PID = 5;
constexpr pid_t OTHER_PID = 6;
constexpr pid_t NON_SCB_PID = 2;
constexpr NodeId START_NODE_ID = 10000;
constexpr uint32_t SMALL_NODE_COUNT = 50;
constexpr uint32_t EXTRA_NODE_COUNT = 10;
constexpr uint32_t HALF_BUCKET_REMAINDER = 100;
constexpr uint32_t INVALID_NODE_STRIDE = 2;
constexpr uint32_t PARENT_ATTACH_STRIDE = 4;
constexpr uint64_t PID_BITS = 32ull;
} // namespace

class ExtRenderNodeDrawableAdapter : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit ExtRenderNodeDrawableAdapter(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas& canvas) {}
};

class RenderNodeGCExtTest : public testing::Test {
public:
    typedef void (*GcTask)(RSTaskMessage::RSTask, const std::string&, int64_t, AppExecFwk::EventQueue::Priority);
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

private:
    void ClearResource();
    void ClearNodeBucket();
    void ClearOffTreeBucket();
    void ClearOffTreeBucketMap();
    void AddNodesWithParent(
        uint32_t nums, pid_t pid, NodeId startId, bool needInvalidNode, std::shared_ptr<RSBaseRenderNode> parent);
    void AddNodes(uint32_t nums, NodeId startId);
    void AddCanvasNodes(uint32_t nums, NodeId startId);
};

void RenderNodeGCExtTest::ClearResource()
{
    ClearOffTreeBucket();
    ClearOffTreeBucketMap();
    ClearNodeBucket();
}

void RenderNodeGCExtTest::ClearNodeBucket()
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    while (!nodeGC.nodeBucket_.empty()) {
        nodeGC.nodeBucket_.pop();
    }
}

void RenderNodeGCExtTest::ClearOffTreeBucket()
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    while (!nodeGC.offTreeBucket_.empty()) {
        nodeGC.offTreeBucket_.pop();
    }
}

void RenderNodeGCExtTest::ClearOffTreeBucketMap()
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    while (!nodeGC.offTreeBucketMap_.empty()) {
        nodeGC.offTreeBucketMap_.pop();
    }
}

void RenderNodeGCExtTest::AddNodesWithParent(
    uint32_t nums, pid_t pid, NodeId startId, bool needInvalidNode, std::shared_ptr<RSBaseRenderNode> parent)
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    std::unordered_map<NodeId, std::shared_ptr<RSBaseRenderNode>> renderNodeMap;
    for (uint32_t i = 0; i < nums; i++) {
        NodeId id = startId + i;
        if (needInvalidNode && i % INVALID_NODE_STRIDE == 0) {
            renderNodeMap[id] = nullptr;
        } else {
            renderNodeMap[id] = std::make_shared<RSBaseRenderNode>(id);
        }
        if (parent) {
            parent->AddChild(renderNodeMap[id]);
        }
    }
    nodeGC.AddToOffTreeNodeBucket(pid, renderNodeMap);
}

void RenderNodeGCExtTest::AddNodes(uint32_t nums, NodeId startId)
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    for (uint32_t i = 0; i < nums; i++) {
        nodeGC.AddToOffTreeNodeBucket(std::make_shared<RSBaseRenderNode>(startId + i));
    }
}

void RenderNodeGCExtTest::AddCanvasNodes(uint32_t nums, NodeId startId)
{
    auto& nodeGC = RSRenderNodeGC::Instance();
    RSRenderNodeAllocator& nodeAllocator = RSRenderNodeAllocator::Instance();
    for (uint32_t i = 0; i < nums; i++) {
        const auto& renderNode = nodeAllocator.CreateRSCanvasRenderNode(startId + i);
        nodeGC.AddToOffTreeNodeBucket(renderNode);
        ExtRenderNodeDrawableAdapter::OnGenerate(renderNode);
    }
}

void RenderNodeGCExtTest::SetUpTestCase()
{
    GcTask testTask = [](RSTaskMessage::RSTask task, const std::string& str, int64_t value,
                          AppExecFwk::EventQueue::Priority priority) { task(); };
    RSRenderNodeGC::Instance().SetMainTask(testTask);
    RSRenderNodeGC::Instance().SetRenderTask(testTask);
}

void RenderNodeGCExtTest::TearDownTestCase() {}
void RenderNodeGCExtTest::SetUp()
{
    ClearResource();
}

void RenderNodeGCExtTest::TearDown()
{
    ClearResource();
}

HWTEST_F(RenderNodeGCExtTest, NodeDestructorInnerWithNullptr001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.NodeDestructorInner(nullptr);
    EXPECT_TRUE(nodeGC.nodeBucket_.empty());
}

HWTEST_F(RenderNodeGCExtTest, NodeDestructorInnerWithSamePointer001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto ptr = std::make_shared<RSRenderNode>(0);
    nodeGC.NodeDestructorInner(ptr.get());
    EXPECT_TRUE(ptr != nullptr);
    nodeGC.NodeDestructorInner(ptr.get());
    EXPECT_TRUE(ptr != nullptr);
}

HWTEST_F(RenderNodeGCExtTest, NodeDestructorWithValidPointer001, TestSize.Level1)
{
    auto ptr = std::make_shared<RSRenderNode>(0);
    RSRenderNodeGC::NodeDestructor(ptr.get());
    EXPECT_TRUE(ptr != nullptr);
}

HWTEST_F(RenderNodeGCExtTest, IsBucketQueueEmpty001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    EXPECT_TRUE(nodeGC.IsBucketQueueEmpty());
    auto ptr = std::make_shared<RSRenderNode>(0).get();
    nodeGC.AddNodeToBucket(ptr);
    EXPECT_FALSE(nodeGC.IsBucketQueueEmpty());
}

HWTEST_F(RenderNodeGCExtTest, AddNodeToBucketBeyondBucketMaxSize001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto ptr = std::make_shared<RSRenderNode>(0).get();
    constexpr int nodeNum = BUCKET_MAX_SIZE + 2;
    for (int i = 0; i < nodeNum; ++i) {
        nodeGC.AddNodeToBucket(ptr);
    }
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 2);
}

HWTEST_F(RenderNodeGCExtTest, AddNodeToBgBucketBeyondBucketMaxSize001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto ptr = std::make_shared<RSRenderNode>(0).get();
    constexpr int nodeNum = BUCKET_MAX_SIZE + 1;
    for (int i = 0; i < nodeNum; ++i) {
        nodeGC.AddNodeToBgBucket(ptr);
    }
    EXPECT_EQ(nodeGC.nodeBgBucket_.size(), 2);
    std::queue<std::vector<RSRenderNode*>> emptyQueue;
    nodeGC.nodeBgBucket_.swap(emptyQueue);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeBucketWhenDisabled001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    RSRenderNodeAllocator& nodeAllocator = RSRenderNodeAllocator::Instance();
    auto ptr = nodeAllocator.CreateRSCanvasRenderNode(0);
    std::queue<std::vector<RSRenderNode*>> tempQueue;
    tempQueue.push({ ptr.get() });
    nodeGC.nodeBucket_.swap(tempQueue);

    nodeGC.isEnable_.store(false);
    nodeGC.ReleaseNodeBucket();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 1);
    nodeGC.isEnable_.store(true);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeBucketWhenEnabled001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    RSRenderNodeAllocator& nodeAllocator = RSRenderNodeAllocator::Instance();
    auto ptr = nodeAllocator.CreateRSCanvasRenderNode(0);
    std::queue<std::vector<RSRenderNode*>> tempQueue;
    tempQueue.push({ ptr.get() });
    nodeGC.nodeBucket_.swap(tempQueue);
    nodeGC.ReleaseNodeBucket();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeBucketWithNullptr001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.AddNodeToBucket(nullptr);
    nodeGC.ReleaseNodeBucket();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeBucketBeyondHighThreshold001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    constexpr int nodeNum = BUCKET_MAX_SIZE * GC_LEVEL_THR_HIGH + 1;
    for (int i = 0; i < nodeNum; ++i) {
        auto ptr = new RSRenderNode(0);
        nodeGC.AddNodeToBucket(ptr);
    }
    nodeGC.ReleaseNodeBucket();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == GC_LEVEL_THR_HIGH);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeMemoryWithEmptyBucket001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    std::queue<std::vector<RSRenderNode*>> tempQueue;
    nodeGC.nodeBucket_.swap(tempQueue);
    nodeGC.ReleaseNodeMemory();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeMemoryBeyondImmediateThreshold001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    constexpr int nodeNum = BUCKET_MAX_SIZE * GC_LEVEL_THR_IMMEDIATE + 1;
    for (int i = 0; i < nodeNum; ++i) {
        auto ptr = new RSRenderNode(i);
        nodeGC.AddNodeToBucket(ptr);
    }
    nodeGC.ReleaseNodeMemory();
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseMainBucketWithoutTask001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.backgroundPidSet_.clear();
    nodeGC.notOnTreeNodeMap_.clear();
    EXPECT_FALSE(nodeGC.CheckHasNodeNotOnTree());
    nodeGC.ReleaseMainBucket(true);
    EXPECT_TRUE(nodeGC.nodeBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseBgBucketWhenEmpty001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    std::queue<std::vector<RSRenderNode*>> emptyQueue;
    nodeGC.nodeBgBucket_.swap(emptyQueue);
    nodeGC.ReleaseBgBucket();
    EXPECT_TRUE(nodeGC.nodeBgBucket_.empty());
}

HWTEST_F(RenderNodeGCExtTest, ReleaseDrawableMemoryWithAdapter001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.ReleaseDrawableMemory();
    EXPECT_TRUE(nodeGC.drawableBucket_.size() == 0);

    std::shared_ptr<const RSRenderNode> otherNode = std::make_shared<const RSRenderNode>(0);
    DrawableV2::RSRenderNodeDrawableAdapter* ptrToNode = new ExtRenderNodeDrawableAdapter(otherNode);
    nodeGC.DrawableDestructorInner(ptrToNode);
    nodeGC.ReleaseDrawableMemory();
    EXPECT_TRUE(nodeGC.drawableBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, DrawableDestructorWithValidPointer001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    std::shared_ptr<const RSRenderNode> otherNode = std::make_shared<const RSRenderNode>(0);
    DrawableV2::RSRenderNodeDrawableAdapter* ptrToNode = new ExtRenderNodeDrawableAdapter(otherNode);
    RSRenderNodeGC::DrawableDestructor(ptrToNode);
    nodeGC.ReleaseDrawableBucket();
    EXPECT_TRUE(nodeGC.drawableBucket_.size() == 0);
}

HWTEST_F(RenderNodeGCExtTest, AddToOffTreeNodeBucketWhenQueueEmpty001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto node = std::make_shared<RSBaseRenderNode>(1);
    nodeGC.AddToOffTreeNodeBucket(node);
    ASSERT_EQ(nodeGC.offTreeBucket_.size(), 1);
}

HWTEST_F(RenderNodeGCExtTest, AddToOffTreeNodeBucketWhenBucketFull001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto node = std::make_shared<RSBaseRenderNode>(1);
    nodeGC.offTreeBucket_.push(std::vector<std::shared_ptr<RSBaseRenderNode>>(OFF_TREE_BUCKET_MAX_SIZE, nullptr));
    nodeGC.AddToOffTreeNodeBucket(node);
    ASSERT_EQ(nodeGC.offTreeBucket_.size(), 2);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketDetachesChild001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    NodeId id = 1;
    auto parent = std::make_shared<RSBaseRenderNode>(id);
    auto child = std::make_shared<RSBaseRenderNode>(++id);
    parent->AddChild(child);
    parent->GenerateFullChildrenList();
    parent->SetIsOnTheTree(true);
    child->SetIsOnTheTree(true);
    nodeGC.AddToOffTreeNodeBucket(parent);
    nodeGC.AddToOffTreeNodeBucket(child);
    ASSERT_EQ(parent->fullChildrenList_->size(), 1);
    nodeGC.ReleaseOffTreeNodeBucket();
    ASSERT_EQ(parent->fullChildrenList_->size(), 0);
    ASSERT_EQ(child->GetParent().lock(), nullptr);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketWithEmptyQueues001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    ClearOffTreeBucket();
    ClearOffTreeBucketMap();
    nodeGC.ReleaseOffTreeNodeBucket();
    EXPECT_EQ(nodeGC.offTreeBucket_.size(), 0);
    EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketBelowMaxSize001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    ClearOffTreeBucketMap();
    auto parent = std::make_shared<RSBaseRenderNode>(1);
    AddNodesWithParent(OFF_TREE_BUCKET_MAX_SIZE - 1, BACKGROUND_PID, START_NODE_ID, false, parent);
    nodeGC.ReleaseOffTreeNodeBucket();
    EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketBeyondMaxSize001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    ClearOffTreeBucketMap();
    AddNodesWithParent(OFF_TREE_BUCKET_MAX_SIZE + HALF_BUCKET_REMAINDER, BACKGROUND_PID, START_NODE_ID, false, nullptr);
    nodeGC.ReleaseOffTreeNodeBucket();
    EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 1);
    EXPECT_EQ(nodeGC.offTreeBucketMap_.front().second.size(), HALF_BUCKET_REMAINDER);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketWithInvalidNodes001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    ClearOffTreeBucketMap();
    AddNodesWithParent(OFF_TREE_BUCKET_MAX_SIZE, BACKGROUND_PID, START_NODE_ID, true, nullptr);
    nodeGC.ReleaseOffTreeNodeBucket();
    EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeBucketWithMixedNodes001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    int32_t nodeNums = OFF_TREE_BUCKET_MAX_SIZE;
    ClearOffTreeBucketMap();
    auto parent = std::make_shared<RSBaseRenderNode>(100);
    for (int i = 0; i < nodeNums; i++) {
        NodeId nodeId = START_NODE_ID + i;
        if (i % INVALID_NODE_STRIDE == 0) {
            auto node = std::make_shared<RSBaseRenderNode>(nodeId);
            nodeGC.AddToOffTreeNodeBucket(node);
            if (i % PARENT_ATTACH_STRIDE == 0) {
                parent->AddChild(node);
            }
        } else {
            nodeGC.AddToOffTreeNodeBucket(nullptr);
        }
    }
    nodeGC.ReleaseOffTreeNodeBucket();
    EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
}

HWTEST_F(RenderNodeGCExtTest, ReleaseFromTreeWithBothBuckets001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    {
        ClearOffTreeBucket();
        AddNodes(OFF_TREE_BUCKET_MAX_SIZE, START_NODE_ID);
        nodeGC.ReleaseFromTree();
        EXPECT_EQ(nodeGC.offTreeBucket_.size(), 0);
    }
    {
        ClearOffTreeBucketMap();
        AddNodesWithParent(OFF_TREE_BUCKET_MAX_SIZE, BACKGROUND_PID, START_NODE_ID, false, nullptr);
        nodeGC.ReleaseFromTree();
        EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
    }
    {
        ClearOffTreeBucket();
        ClearOffTreeBucketMap();
        AddNodesWithParent(OFF_TREE_BUCKET_MAX_SIZE, BACKGROUND_PID, START_NODE_ID, false, nullptr);
        AddNodes(OFF_TREE_BUCKET_MAX_SIZE, START_NODE_ID * PID_BITS);
        nodeGC.ReleaseFromTree();
        EXPECT_EQ(nodeGC.offTreeBucketMap_.size(), 0);
        EXPECT_EQ(nodeGC.offTreeBucket_.size(), 0);
    }
}

HWTEST_F(RenderNodeGCExtTest, ReleaseOffTreeNodeForBucketWithCallback001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    ClearOffTreeBucket();
    nodeGC.ReleaseOffTreeNodeForBucket(nullptr);
    EXPECT_TRUE(nodeGC.offTreeBucket_.empty());

    AddNodes(1, START_NODE_ID);
    nodeGC.ReleaseOffTreeNodeForBucket(nullptr);
    EXPECT_TRUE(nodeGC.offTreeBucket_.empty());
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodePidRemovesBackgroundPid001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.backgroundPidSet_.insert(BACKGROUND_PID);
    nodeGC.ReleaseNodePid(BACKGROUND_PID);
    EXPECT_EQ(nodeGC.backgroundPidSet_.end(), nodeGC.backgroundPidSet_.find(BACKGROUND_PID));
}

HWTEST_F(RenderNodeGCExtTest, ReleaseNodeNotOnTreeRemovesPidEntry001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    auto node = std::make_shared<RSRenderNode>(0);
    EXPECT_NE(node, nullptr);
    std::weak_ptr<RSBaseRenderNode> ptrnode = node->weak_from_this();
    nodeGC.notOnTreeNodeMap_[BACKGROUND_PID][node->GetId()] = ptrnode;
    nodeGC.ReleaseNodeNotOnTree(BACKGROUND_PID);
    EXPECT_EQ(nodeGC.notOnTreeNodeMap_.end(), nodeGC.notOnTreeNodeMap_.find(BACKGROUND_PID));
}

HWTEST_F(RenderNodeGCExtTest, EraseFromNotOnTreeNodeMap001, TestSize.Level1)
{
    RSRenderNodeGC& nodeGC = RSRenderNodeGC::Instance();
    nodeGC.scbPid_ = NON_SCB_PID + 1;
    NodeId nodeId = (static_cast<NodeId>(NON_SCB_PID) << PID_BITS) | 1;
    nodeGC.notOnTreeNodeMap_[NON_SCB_PID][nodeId] = {};
    nodeGC.EraseFromNotOnTreeNodeMap(nodeId);
    EXPECT_EQ(nodeGC.notOnTreeNodeMap_.end(), nodeGC.notOnTreeNodeMap_.find(NON_SCB_PID));

    NodeId scbNodeId = (static_cast<NodeId>(nodeGC.scbPid_) << PID_BITS) | 1;
    nodeGC.notOnTreeNodeMap_[nodeGC.scbPid_][scbNodeId] = {};
    nodeGC.EraseFromNotOnTreeNodeMap(scbNodeId);
    EXPECT_NE(nodeGC.notOnTreeNodeMap_.end(), nodeGC.notOnTreeNodeMap_.find(nodeGC.scbPid_));
    nodeGC.notOnTreeNodeMap_.clear();
}
} // namespace Rosen
} // namespace OHOS
