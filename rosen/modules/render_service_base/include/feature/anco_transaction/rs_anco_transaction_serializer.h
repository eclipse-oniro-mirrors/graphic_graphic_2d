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
#ifndef RS_ANCO_TRANSACTION_SERIALIZER_H
#define RS_ANCO_TRANSACTION_SERIALIZER_H

#ifndef ROSEN_CROSS_PLATFORM
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_map>

#include "common/rs_macros.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_render_node_map.h"
#include "transaction/rs_transaction_data.h"

namespace OHOS {
namespace Rosen {
class RSB_EXPORT RSAncoTransactionSerializer {
public:
    static RSAncoTransactionSerializer& GetInstance();

    void Prepare(std::unique_ptr<RSTransactionData>& transactionData, const RSRenderNodeMap& renderNodeMap);
    bool Process(RSContext& context);
    void RemoveAllByPid(pid_t pid);
    void DumpInfo(std::string& dumpString);

    bool CheckAncoCompositeOnly(const std::shared_ptr<TransactionDataMap>& transactionDataEffective) const;
    void QueryAndResetCommandProcessFlag(bool& hasCommandProcess, bool& doDirectCompositionSupport);

private:
    RSAncoTransactionSerializer() = default;
    ~RSAncoTransactionSerializer() = default;
    RSAncoTransactionSerializer(const RSAncoTransactionSerializer&) = delete;
    RSAncoTransactionSerializer& operator=(const RSAncoTransactionSerializer&) = delete;

    bool IsAncoTransaction(RSTransactionData& transactionData, const RSRenderNodeMap& renderNodeMap) const;
    void ProcessEachCommandQueue(std::queue<std::unique_ptr<RSCommand>>& cmdQueue, RSContext& context,
        bool& isSetBufferCmdOnly, bool& doDirectCompositionSupport);

    using singlePidCmdMap = std::map<uint64_t, std::queue<std::unique_ptr<RSCommand>>>;
    using surfaceTransactionCmdMap = std::map<uint64_t, singlePidCmdMap>;

    std::mutex mutex_;
    std::unordered_map<pid_t, surfaceTransactionCmdMap> pendingCmdMap_;
    uint64_t nextSeq_ = 0;
    bool hasCommandProcess_ = false;
    bool isSetBufferCmdOnly_ = true;
    bool doDirectCompositionSupportByCmd_ = true;
    bool hasMultiplePids_ = false;
    pid_t directCompositionPid_ = 0;
};
} // namespace Rosen
} // namespace OHOS
#endif // ROSEN_CROSS_PLATFORM
#endif // RS_ANCO_TRANSACTION_SERIALIZER_H