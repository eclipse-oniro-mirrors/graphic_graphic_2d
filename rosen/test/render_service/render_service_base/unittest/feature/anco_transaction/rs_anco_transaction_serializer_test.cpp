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

#include "command/rs_command.h"
#include "command/rs_delegate_composite_command.h"
#include "common/rs_anco_type.h"
#include "feature/anco_transaction/rs_anco_transaction_serializer.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_surface_render_node.h"
#include "transaction/rs_transaction_data.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr uint32_t MAX_MAP_SIZE = 10000;
constexpr pid_t FIRST_PID = 5001;
constexpr pid_t SECOND_PID = 5002;
constexpr uint64_t FIRST_TOKEN = 100;
constexpr uint64_t SECOND_TOKEN = 200;
constexpr uint16_t TEST_CMD_TYPE = 1;
constexpr NodeId ATOMIC_NODE_ID = 880001;
constexpr NodeId NORMAL_NODE_ID = 880002;
constexpr NodeId MISSING_NODE_ID = 880003;
} // namespace

#ifndef ROSEN_CROSS_PLATFORM
class TestAncoCommand : public RSCommand {
public:
    TestAncoCommand(NodeId nodeId, uint16_t type, uint16_t subType, std::shared_ptr<int> processCount = nullptr)
        : nodeId_(nodeId), type_(type), subType_(subType), processCount_(std::move(processCount))
    {}

    void Process(RSContext& context) override
    {
        (void)context;
        if (processCount_ != nullptr) {
            ++(*processCount_);
        }
    }

    uint16_t GetType() const override
    {
        return type_;
    }

    uint16_t GetSubType() const override
    {
        return subType_;
    }

    NodeId GetNodeId() const override
    {
        return nodeId_;
    }

private:
    NodeId nodeId_ = 0;
    uint16_t type_ = 0;
    uint16_t subType_ = 0;
    std::shared_ptr<int> processCount_ = nullptr;
};

class RSAncoTransactionSerializerTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetSerializer();
    }

    void TearDown() override
    {
        ResetSerializer();
    }

    static void ResetSerializer()
    {
        auto& serializer = RSAncoTransactionSerializer::GetInstance();
        serializer.pendingCmdMap_.clear();
        serializer.nextSeq_ = 0;
        serializer.hasCommandProcess_ = false;
        serializer.isSetBufferCmdOnly_ = true;
        serializer.doDirectCompositionSupportByCmd_ = true;
        serializer.hasMultiplePids_ = false;
        serializer.directCompositionPid_ = 0;
    }

    static std::shared_ptr<RSSurfaceRenderNode> RegisterSurfaceNode(
        const std::shared_ptr<RSContext>& context, NodeId nodeId, uint32_t ancoFlags = 0)
    {
        auto node = std::make_shared<RSSurfaceRenderNode>(nodeId, context);
        if (ancoFlags != 0) {
            node->SetAncoFlags(ancoFlags);
        }
        context->GetMutableNodeMap().RegisterRenderNode(node);
        return node;
    }

    static std::unique_ptr<RSTransactionData> MakeTransaction(pid_t pid, uint64_t token)
    {
        auto data = std::make_unique<RSTransactionData>();
        data->SetSendingPid(pid);
        data->token_ = token;
        return data;
    }

    static void AddPayload(RSTransactionData& data, NodeId payloadNodeId, std::unique_ptr<RSCommand> command)
    {
        data.GetPayload().emplace_back(payloadNodeId, FollowType::NONE, std::move(command));
    }

    static std::unique_ptr<RSCommand> MakeBufferCommand(NodeId nodeId)
    {
        return std::make_unique<TransactionBufferCommand>(nodeId);
    }

    static void PrepareBufferTransaction(const std::shared_ptr<RSContext>& context, pid_t pid, uint64_t token)
    {
        auto data = MakeTransaction(pid, token);
        AddPayload(*data, ATOMIC_NODE_ID, MakeBufferCommand(ATOMIC_NODE_ID));
        RSAncoTransactionSerializer::GetInstance().Prepare(data, context->GetNodeMap());
        ASSERT_TRUE(data->GetPayload().empty());
    }
};

/**
 * @tc.name: GetInstance001
 * @tc.desc: GetInstance returns the same singleton.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, GetInstance001, TestSize.Level1)
{
    auto& first = RSAncoTransactionSerializer::GetInstance();
    auto& second = RSAncoTransactionSerializer::GetInstance();
    EXPECT_EQ(&first, &second);
}

/**
 * @tc.name: PrepareNullTransaction001
 * @tc.desc: Prepare ignores a null transaction.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareNullTransaction001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    std::unique_ptr<RSTransactionData> data = nullptr;
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    EXPECT_NO_FATAL_FAILURE(serializer.Prepare(data, context->GetNodeMap()));
    EXPECT_TRUE(serializer.pendingCmdMap_.empty());
}

/**
 * @tc.name: PrepareNonAncoTransaction001
 * @tc.desc: Non-ANCO, missing and non-surface nodes keep the payload untouched.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareNonAncoTransaction001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, NORMAL_NODE_ID);
    auto& serializer = RSAncoTransactionSerializer::GetInstance();

    auto normalData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*normalData, NORMAL_NODE_ID, MakeBufferCommand(NORMAL_NODE_ID));
    serializer.Prepare(normalData, context->GetNodeMap());
    EXPECT_FALSE(normalData->GetPayload().empty());

    auto missingData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*missingData, MISSING_NODE_ID, MakeBufferCommand(MISSING_NODE_ID));
    serializer.Prepare(missingData, context->GetNodeMap());
    EXPECT_FALSE(missingData->GetPayload().empty());

    auto payloadNodeData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*payloadNodeData, NORMAL_NODE_ID, std::make_unique<TestAncoCommand>(
        NORMAL_NODE_ID, TEST_CMD_TYPE, 0));
    serializer.Prepare(payloadNodeData, context->GetNodeMap());
    EXPECT_FALSE(payloadNodeData->GetPayload().empty());
    EXPECT_TRUE(serializer.pendingCmdMap_.empty());
}

/**
 * @tc.name: PrepareAncoTransaction001
 * @tc.desc: ATOMIC_CONSUME node moves commands out of payload and into the pending queue.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareAncoTransaction001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*data, ATOMIC_NODE_ID, std::make_unique<TestAncoCommand>(
        0, RSCommandType::DELEGATE_COMPOSITE, RSDelegateCompositeCommandType::TRANSACTION_BUFFER));

    serializer.Prepare(data, context->GetNodeMap());
    EXPECT_TRUE(data->GetPayload().empty());
    ASSERT_EQ(serializer.pendingCmdMap_.size(), 1u);
    ASSERT_EQ(serializer.pendingCmdMap_[FIRST_PID].size(), 1u);
    EXPECT_EQ(serializer.pendingCmdMap_[FIRST_PID][FIRST_TOKEN].size(), 1u);
}

/**
 * @tc.name: PrepareCommandNodeIdZeroFallback001
 * @tc.desc: Payload node id is used when a command reports node id 0.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareCommandNodeIdZeroFallback001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    auto command = std::make_unique<TestAncoCommand>(
        NORMAL_NODE_ID, RSCommandType::DELEGATE_COMPOSITE, RSDelegateCompositeCommandType::TRANSACTION_BUFFER);
    AddPayload(*data, ATOMIC_NODE_ID, std::move(command));

    serializer.Prepare(data, context->GetNodeMap());
    EXPECT_TRUE(data->GetPayload().empty());
    EXPECT_EQ(serializer.pendingCmdMap_[FIRST_PID][FIRST_TOKEN].size(), 1u);
}

/**
 * @tc.name: PrepareMultipleNodeIds001
 * @tc.desc: Commands reporting multiple node ids are classified by any atomic node.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareMultipleNodeIds001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    RegisterSurfaceNode(context, NORMAL_NODE_ID);
    auto& serializer = RSAncoTransactionSerializer::GetInstance();

    std::vector<RSTransactionConfig> configs(2);
    configs[0].nodeId = ATOMIC_NODE_ID;
    configs[1].nodeId = NORMAL_NODE_ID;
    auto atomicData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*atomicData, NORMAL_NODE_ID,
        std::make_unique<TransactionBufferCommand>(configs, NORMAL_NODE_ID));
    serializer.Prepare(atomicData, context->GetNodeMap());
    EXPECT_TRUE(atomicData->GetPayload().empty());

    ResetSerializer();
    std::vector<RSTransactionConfig> normalConfigs(1);
    normalConfigs[0].nodeId = NORMAL_NODE_ID;
    auto normalData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*normalData, NORMAL_NODE_ID,
        std::make_unique<TransactionBufferCommand>(normalConfigs, NORMAL_NODE_ID));
    serializer.Prepare(normalData, context->GetNodeMap());
    EXPECT_FALSE(normalData->GetPayload().empty());
}

/**
 * @tc.name: PreparePayloadTooLarge001
 * @tc.desc: Payload larger than MAX_MAP_SIZE is rejected without consuming commands.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PreparePayloadTooLarge001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    auto& payload = data->GetPayload();
    payload.reserve(MAX_MAP_SIZE + 1);
    payload.emplace_back(ATOMIC_NODE_ID, FollowType::NONE, std::unique_ptr<RSCommand>());
    for (uint32_t i = 1; i <= MAX_MAP_SIZE; ++i) {
        payload.emplace_back(NORMAL_NODE_ID, FollowType::NONE, std::unique_ptr<RSCommand>());
    }

    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.Prepare(data, context->GetNodeMap());
    EXPECT_EQ(data->GetPayload().size(), MAX_MAP_SIZE + 1);
    EXPECT_TRUE(serializer.pendingCmdMap_.empty());
}

/**
 * @tc.name: PrepareEmptyCommandQueue001
 * @tc.desc: Null commands are erased and leave no pending sequence to process.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareEmptyCommandQueue001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*data, ATOMIC_NODE_ID, nullptr);

    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.Prepare(data, context->GetNodeMap());
    EXPECT_TRUE(data->GetPayload().empty());
    EXPECT_EQ(serializer.nextSeq_, 0u);
    ASSERT_EQ(serializer.pendingCmdMap_.size(), 1u);
    EXPECT_TRUE(serializer.pendingCmdMap_[FIRST_PID][FIRST_TOKEN].empty());
    EXPECT_FALSE(serializer.Process(*context));
    EXPECT_TRUE(serializer.pendingCmdMap_.empty());
}

/**
 * @tc.name: PrepareMapSizeLimit001
 * @tc.desc: Pid, token and index maps reject new entries at MAX_MAP_SIZE.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, PrepareMapSizeLimit001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();

    for (uint32_t i = 0; i < MAX_MAP_SIZE; ++i) {
        serializer.pendingCmdMap_[static_cast<pid_t>(i + 1)];
    }
    auto pidData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*pidData, ATOMIC_NODE_ID, MakeBufferCommand(ATOMIC_NODE_ID));
    serializer.Prepare(pidData, context->GetNodeMap());
    EXPECT_FALSE(pidData->GetPayload().empty());

    ResetSerializer();
    for (uint32_t i = 0; i < MAX_MAP_SIZE; ++i) {
        serializer.pendingCmdMap_[FIRST_PID][i];
    }
    auto tokenData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*tokenData, ATOMIC_NODE_ID, MakeBufferCommand(ATOMIC_NODE_ID));
    serializer.Prepare(tokenData, context->GetNodeMap());
    EXPECT_FALSE(tokenData->GetPayload().empty());

    ResetSerializer();
    for (uint32_t i = 0; i < MAX_MAP_SIZE; ++i) {
        serializer.pendingCmdMap_[FIRST_PID][FIRST_TOKEN][i] = {};
    }
    auto indexData = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*indexData, ATOMIC_NODE_ID, MakeBufferCommand(ATOMIC_NODE_ID));
    serializer.Prepare(indexData, context->GetNodeMap());
    EXPECT_FALSE(indexData->GetPayload().empty());
}

/**
 * @tc.name: ProcessBufferCommand001
 * @tc.desc: Buffer command sets direct-composition flags and supports matching pid map.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessBufferCommand001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    PrepareBufferTransaction(context, FIRST_PID, FIRST_TOKEN);

    ASSERT_FALSE(serializer.Process(*context));
    EXPECT_TRUE(serializer.hasCommandProcess_);
    EXPECT_TRUE(serializer.isSetBufferCmdOnly_);
    EXPECT_TRUE(serializer.doDirectCompositionSupportByCmd_);
    EXPECT_FALSE(serializer.hasMultiplePids_);
    EXPECT_EQ(serializer.directCompositionPid_, FIRST_PID);
    EXPECT_TRUE(serializer.CheckAncoCompositeOnly(nullptr));

    auto emptyMap = std::make_shared<TransactionDataMap>();
    EXPECT_TRUE(serializer.CheckAncoCompositeOnly(emptyMap));
    auto matchedMap = std::make_shared<TransactionDataMap>();
    (*matchedMap)[FIRST_PID];
    EXPECT_TRUE(serializer.CheckAncoCompositeOnly(matchedMap));
    auto mismatchedMap = std::make_shared<TransactionDataMap>();
    (*mismatchedMap)[SECOND_PID];
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(mismatchedMap));
    auto multiMap = std::make_shared<TransactionDataMap>();
    (*multiMap)[FIRST_PID];
    (*multiMap)[SECOND_PID];
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(multiMap));
}

/**
 * @tc.name: CheckAncoCompositeOnly001
 * @tc.desc: Multiple pids or missing direct-composition pid reject ANCO composite-only.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, CheckAncoCompositeOnly001, TestSize.Level1)
{
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.hasCommandProcess_ = true;
    serializer.doDirectCompositionSupportByCmd_ = true;
    serializer.hasMultiplePids_ = true;
    serializer.directCompositionPid_ = FIRST_PID;
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(nullptr));

    serializer.hasMultiplePids_ = false;
    serializer.directCompositionPid_ = 0;
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(nullptr));
}

/**
 * @tc.name: ProcessNonBufferCommand001
 * @tc.desc: Non buffer command is processed but disables direct composition support.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessNonBufferCommand001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto processCount = std::make_shared<int>(0);
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*data, ATOMIC_NODE_ID,
        std::make_unique<TestAncoCommand>(ATOMIC_NODE_ID, TEST_CMD_TYPE, 0, processCount));

    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.Prepare(data, context->GetNodeMap());
    ASSERT_TRUE(data->GetPayload().empty());

    ASSERT_FALSE(serializer.Process(*context));
    EXPECT_EQ(*processCount, 1);
    EXPECT_TRUE(serializer.hasCommandProcess_);
    EXPECT_FALSE(serializer.isSetBufferCmdOnly_);
    EXPECT_FALSE(serializer.doDirectCompositionSupportByCmd_);
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(nullptr));
}

/**
 * @tc.name: ProcessSurfaceTransactionCommand001
 * @tc.desc: SurfaceTransactionCommand subtype counts as a buffer command.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessSurfaceTransactionCommand001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto processCount = std::make_shared<int>(0);
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*data, ATOMIC_NODE_ID, std::make_unique<TestAncoCommand>(
        ATOMIC_NODE_ID, RSCommandType::DELEGATE_COMPOSITE,
        RSDelegateCompositeCommandType::SURFACE_TRANSACTION_CMD, processCount));

    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.Prepare(data, context->GetNodeMap());
    ASSERT_FALSE(serializer.Process(*context));
    EXPECT_EQ(*processCount, 1);
    EXPECT_TRUE(serializer.doDirectCompositionSupportByCmd_);
    EXPECT_TRUE(serializer.CheckAncoCompositeOnly(nullptr));
}

/**
 * @tc.name: ProcessInvalidCallingPid001
 * @tc.desc: Command with invalid calling pid is skipped.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessInvalidCallingPid001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto processCount = std::make_shared<int>(0);
    auto command = std::make_unique<TestAncoCommand>(
        ATOMIC_NODE_ID, RSCommandType::DELEGATE_COMPOSITE,
        RSDelegateCompositeCommandType::TRANSACTION_BUFFER, processCount);
    command->SetCallingPidValid(false);
    auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
    AddPayload(*data, ATOMIC_NODE_ID, std::move(command));

    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    serializer.Prepare(data, context->GetNodeMap());
    ASSERT_FALSE(serializer.Process(*context));
    EXPECT_EQ(*processCount, 0);
    EXPECT_FALSE(serializer.hasCommandProcess_);
    EXPECT_TRUE(serializer.doDirectCompositionSupportByCmd_);
    EXPECT_FALSE(serializer.CheckAncoCompositeOnly(nullptr));
}

/**
 * @tc.name: ProcessEachCommandQueue001
 * @tc.desc: Direct queue processing skips null commands and keeps flags for empty input.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessEachCommandQueue001, TestSize.Level1)
{
    std::queue<std::unique_ptr<RSCommand>> cmdQueue;
    cmdQueue.push(nullptr);
    RSContext context;
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    bool isSetBufferCmdOnly = true;
    bool doDirectCompositionSupport = true;
    serializer.ProcessEachCommandQueue(cmdQueue, context, isSetBufferCmdOnly, doDirectCompositionSupport);
    EXPECT_TRUE(cmdQueue.empty());
    EXPECT_TRUE(isSetBufferCmdOnly);
    EXPECT_TRUE(doDirectCompositionSupport);
    EXPECT_FALSE(serializer.hasCommandProcess_);
}

/**
 * @tc.name: ProcessMultipleSequences001
 * @tc.desc: Only one pending sequence per token is processed per Process call.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessMultipleSequences001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto processCount = std::make_shared<int>(0);
    auto& serializer = RSAncoTransactionSerializer::GetInstance();

    for (uint64_t i = 0; i < 2; ++i) {
        auto data = MakeTransaction(FIRST_PID, FIRST_TOKEN);
        AddPayload(*data, ATOMIC_NODE_ID, std::make_unique<TestAncoCommand>(
            ATOMIC_NODE_ID, RSCommandType::DELEGATE_COMPOSITE,
            RSDelegateCompositeCommandType::TRANSACTION_BUFFER, processCount));
        serializer.Prepare(data, context->GetNodeMap());
        ASSERT_TRUE(data->GetPayload().empty());
    }
    EXPECT_EQ(serializer.pendingCmdMap_[FIRST_PID][FIRST_TOKEN].size(), 2u);

    EXPECT_TRUE(serializer.Process(*context));
    EXPECT_EQ(*processCount, 1);
    EXPECT_FALSE(serializer.Process(*context));
    EXPECT_EQ(*processCount, 2);
    EXPECT_TRUE(serializer.pendingCmdMap_.empty());
}

/**
 * @tc.name: ProcessMultipleTokens001
 * @tc.desc: Pending tokens and pids are drained and multiple pids disable direct composition.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, ProcessMultipleTokens001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    PrepareBufferTransaction(context, FIRST_PID, FIRST_TOKEN);
    PrepareBufferTransaction(context, FIRST_PID, SECOND_TOKEN);
    PrepareBufferTransaction(context, SECOND_PID, FIRST_TOKEN);

    EXPECT_FALSE(serializer.Process(*context));
    EXPECT_TRUE(serializer.hasMultiplePids_);
    EXPECT_FALSE(serializer.doDirectCompositionSupportByCmd_);
    bool hasCommandProcess = false;
    bool doDirectCompositionSupport = true;
    serializer.QueryAndResetCommandProcessFlag(hasCommandProcess, doDirectCompositionSupport);
    EXPECT_TRUE(hasCommandProcess);
    EXPECT_FALSE(doDirectCompositionSupport);
    EXPECT_FALSE(serializer.hasCommandProcess_);
    EXPECT_TRUE(serializer.doDirectCompositionSupportByCmd_);
    EXPECT_FALSE(serializer.hasMultiplePids_);
    EXPECT_EQ(serializer.directCompositionPid_, 0);
}

/**
 * @tc.name: RemoveAllByPidAndDumpInfo001
 * @tc.desc: RemoveAllByPid drops pending queues and DumpInfo reports pending pid count.
 * @tc.type: FUNC
 */
HWTEST_F(RSAncoTransactionSerializerTest, RemoveAllByPidAndDumpInfo001, TestSize.Level1)
{
    auto context = std::make_shared<RSContext>();
    RegisterSurfaceNode(context, ATOMIC_NODE_ID, static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME));
    auto& serializer = RSAncoTransactionSerializer::GetInstance();
    PrepareBufferTransaction(context, FIRST_PID, FIRST_TOKEN);

    std::string dumpString;
    serializer.DumpInfo(dumpString);
    EXPECT_NE(dumpString.find("pendingPids = 1"), std::string::npos);

    serializer.RemoveAllByPid(FIRST_PID);
    serializer.RemoveAllByPid(MISSING_NODE_ID);
    dumpString.clear();
    serializer.DumpInfo(dumpString);
    EXPECT_NE(dumpString.find("pendingPids = 0"), std::string::npos);
    EXPECT_FALSE(serializer.Process(*context));
}
#endif
} // namespace OHOS::Rosen
