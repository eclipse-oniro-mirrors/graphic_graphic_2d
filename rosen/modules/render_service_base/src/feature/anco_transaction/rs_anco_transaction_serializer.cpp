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
#ifndef ROSEN_CROSS_PLATFORM
#include "feature/anco_transaction/rs_anco_transaction_serializer.h"

#include <cinttypes>

#include "command/rs_delegate_composite_command.h"
#include "command/rs_node_command.h"
#include "command/rs_surface_node_command.h"
#include "common/rs_anco_type.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_log.h"
#include "rs_trace.h"

namespace OHOS {
namespace Rosen {
namespace {
constexpr uint32_t MAX_MAP_SIZE = 10000;
} // namespace

RSAncoTransactionSerializer& RSAncoTransactionSerializer::GetInstance()
{
    static RSAncoTransactionSerializer instance;
    return instance;
}

bool RSAncoTransactionSerializer::IsAncoTransaction(RSTransactionData& transactionData,
    const RSRenderNodeMap& nodeMap) const
{
    for (auto& payload : transactionData.GetPayload()) {
        NodeId payloadNodeId = std::get<0>(payload);
        auto& command = std::get<2>(payload);
        std::vector<NodeId> nodeIds;
        if (command != nullptr) {
            nodeIds = command->GetAllNodeIds();
        }
        if (nodeIds.empty() || (nodeIds.size() == 1 && nodeIds.front() == 0 && payloadNodeId != 0)) {
            nodeIds = { payloadNodeId };
        }
        for (NodeId nodeId : nodeIds) {
            auto surfaceNode = nodeMap.GetRenderNode<RSSurfaceRenderNode>(nodeId);
            uint32_t ancoFlags = surfaceNode != nullptr ? surfaceNode->GetAncoFlags() : 0;
            bool isAtomicConsume = surfaceNode != nullptr &&
                (ancoFlags & static_cast<uint32_t>(AncoFlags::ATOMIC_CONSUME)) != 0;
            if (isAtomicConsume) {
                return true;
            }
        }
    }
    return false;
}

void RSAncoTransactionSerializer::Prepare(std::unique_ptr<RSTransactionData>& transactionData,
    const RSRenderNodeMap& nodeMap)
{
    if (transactionData == nullptr) {
        return;
    }
    if (!IsAncoTransaction(*transactionData, nodeMap)) {
        return;
    }
    auto& payload = transactionData->GetPayload();
    if (payload.empty()) {
        RS_LOGE("RSAncoTransactionSerializer::Prepare payload is empty");
        return;
    }
    if (payload.size() > MAX_MAP_SIZE) {
        RS_LOGE("RSAncoTransactionSerializer::Prepare payload size is too large: %{public}zu", payload.size());
        return;
    }

    pid_t sendingPid = transactionData->GetSendingPid();
    uint64_t token = transactionData->GetToken();
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = pendingCmdMap_.find(sendingPid);
    if (it == pendingCmdMap_.end()) {
        if (pendingCmdMap_.size() >= MAX_MAP_SIZE) {
            RS_LOGE("RSAncoTransactionSerializer::Prepare fail, pid map over size");
            return;
        }
        it = pendingCmdMap_.emplace(sendingPid, surfaceTransactionCmdMap()).first;
    }
    auto& tokenCmdMap = it->second;
    auto tokenIt = tokenCmdMap.find(token);
    if (tokenIt == tokenCmdMap.end()) {
        if (tokenCmdMap.size() >= MAX_MAP_SIZE) {
            RS_LOGE("RSAncoTransactionSerializer::Prepare fail, token map over size");
            return;
        }
        tokenIt = tokenCmdMap.emplace(token, singlePidCmdMap()).first;
    }
    auto& indexCmdMap = tokenIt->second;
    if (indexCmdMap.size() >= MAX_MAP_SIZE) {
        RS_LOGE("RSAncoTransactionSerializer::Prepare fail, index map over size");
        return;
    }

    std::queue<std::unique_ptr<RSCommand>> cmdQueue;
    for (auto payloadIt = payload.begin(); payloadIt != payload.end();) {
        auto& command = std::get<2>(*payloadIt);
        if (command != nullptr) {
            cmdQueue.push(std::move(command));
        }
        payloadIt = payload.erase(payloadIt);
    }
    if (cmdQueue.empty()) {
        return;
    }
    size_t cmdCount = cmdQueue.size();
    uint64_t seq = nextSeq_++;
    indexCmdMap[seq] = std::move(cmdQueue);
}

bool RSAncoTransactionSerializer::Process(RSContext& context)
{
    hasCommandProcess_ = false;
    isSetBufferCmdOnly_ = true;
    doDirectCompositionSupportByCmd_ = true;
    hasMultiplePids_ = false;
    directCompositionPid_ = 0;
    std::unordered_map<pid_t, std::map<uint64_t, std::queue<std::unique_ptr<RSCommand>>>> processCmdMap;
    bool hasPending = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pendingCmdMap_.empty()) {
            return false;
        }
        for (auto pidIt = pendingCmdMap_.begin(); pidIt != pendingCmdMap_.end();) {
            auto& tokenCmdMap = pidIt->second;
            for (auto tokenIt = tokenCmdMap.begin(); tokenIt != tokenCmdMap.end();) {
                auto& indexCmdMap = tokenIt->second;
                auto indexIt = indexCmdMap.begin();
                if (indexIt != indexCmdMap.end()) {
                    size_t cmdCount = indexIt->second.size();
                    uint64_t seq = indexIt->first;
                    processCmdMap[pidIt->first][tokenIt->first] = std::move(indexIt->second);
                    indexCmdMap.erase(indexIt);
                }
                if (indexCmdMap.empty()) {
                    tokenIt = tokenCmdMap.erase(tokenIt);
                    continue;
                }
                ++tokenIt;
            }
            if (tokenCmdMap.empty()) {
                pidIt = pendingCmdMap_.erase(pidIt);
                continue;
            }
            ++pidIt;
        }
        hasPending = !pendingCmdMap_.empty();
    }

    for (auto& pidCmdMap : processCmdMap) {
        if (directCompositionPid_ == 0) {
            directCompositionPid_ = pidCmdMap.first;
        } else if (directCompositionPid_ != pidCmdMap.first) {
            hasMultiplePids_ = true;
        }
        for (auto& tokenCmdMap : pidCmdMap.second) {
            ProcessEachCommandQueue(tokenCmdMap.second, context, isSetBufferCmdOnly_,
                doDirectCompositionSupportByCmd_);
        }
    }
    if (hasMultiplePids_) {
        doDirectCompositionSupportByCmd_ = false;
    }
    return hasPending;
}

void RSAncoTransactionSerializer::ProcessEachCommandQueue(std::queue<std::unique_ptr<RSCommand>>& cmdQueue,
    RSContext& context, bool& isSetBufferCmdOnly, bool& doDirectCompositionSupport)
{
    while (!cmdQueue.empty()) {
        std::unique_ptr<RSCommand> cmd = std::move(cmdQueue.front());
        cmdQueue.pop();
        bool valid = cmd != nullptr && cmd->IsCallingPidValid();
        if (!valid) {
            continue;
        }
        uint16_t cmdType = cmd->GetType();
        uint16_t cmdSubType = cmd->GetSubType();
        NodeId cmdNodeId = cmd->GetNodeId();
        cmd->Process(context);
        hasCommandProcess_ = true;
        bool isBufferCmd = (cmdType == RSCommandType::DELEGATE_COMPOSITE) &&
            (cmdSubType == RSDelegateCompositeCommandType::TRANSACTION_BUFFER ||
            cmdSubType == RSDelegateCompositeCommandType::SURFACE_TRANSACTION_CMD);
        isSetBufferCmdOnly = isSetBufferCmdOnly && isBufferCmd;
        doDirectCompositionSupport = doDirectCompositionSupport && isBufferCmd;
    }
}

bool RSAncoTransactionSerializer::CheckAncoCompositeOnly(
    const std::shared_ptr<TransactionDataMap>& transactionDataEffective) const
{
    bool mapEmpty = transactionDataEffective == nullptr || transactionDataEffective->empty();
    size_t mapSize = transactionDataEffective == nullptr ? 0 : transactionDataEffective->size();
    pid_t mapPid = mapEmpty ? 0 : transactionDataEffective->begin()->first;
    bool pidMatched = mapEmpty || (mapSize == 1 && mapPid == directCompositionPid_);
    bool pass = hasCommandProcess_ && doDirectCompositionSupportByCmd_ && !hasMultiplePids_ &&
        directCompositionPid_ != 0 && pidMatched;
    return pass;
}

void RSAncoTransactionSerializer::QueryAndResetCommandProcessFlag(bool& hasCommandProcess,
    bool& doDirectCompositionSupport)
{
    hasCommandProcess = hasCommandProcess_;
    doDirectCompositionSupport = doDirectCompositionSupportByCmd_ && !hasMultiplePids_;
    hasCommandProcess_ = false;
    doDirectCompositionSupportByCmd_ = true;
    isSetBufferCmdOnly_ = true;
    hasMultiplePids_ = false;
    directCompositionPid_ = 0;
}

void RSAncoTransactionSerializer::RemoveAllByPid(pid_t pid)
{
    std::lock_guard<std::mutex> lock(mutex_);
    pendingCmdMap_.erase(pid);
}

void RSAncoTransactionSerializer::DumpInfo(std::string& dumpString)
{
    std::lock_guard<std::mutex> lock(mutex_);
    dumpString += "RSAncoTransactionSerializer: pendingPids = " + std::to_string(pendingCmdMap_.size()) + "\n";
}
} // namespace Rosen
} // namespace OHOS::Rosen
#endif // ROSEN_CROSS_PLATFORM