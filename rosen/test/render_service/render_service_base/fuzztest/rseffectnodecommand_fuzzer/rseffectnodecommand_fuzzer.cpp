/*
 * Copyright (c) 2026 HUA[REPLACED] Device Co., Ltd.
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

#include "rseffectnodecommand_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <securec.h>
#include <unistd.h>

#include "command/rs_effect_node_command.h"
#include "pipeline/rs_render_node_gc.h"
#include "common/rs_background_thread.h"

namespace OHOS {
namespace Rosen {
auto g_pid = getpid();
bool DoEffectNodeCommand(FuzzedDataProvider& fdp)
{
    RSContext context;
    auto nodeId = static_cast<NodeId>(g_pid) << 32;
    bool isTextureExportNode = fdp.ConsumeBool();

    EffectNodeCommandHelper::Create(context, nodeId, isTextureExportNode);
    context.GetMutableNodeMap().FilterNodeByPid(getpid(), true);
    RSRenderNodeGC::Instance().ReleaseNodeMemory(true);
    RSBackgroundThread::Instance().PostSyncTask([]() {});
    return true;
}
} // namespace Rosen
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::Rosen::DoEffectNodeCommand(fdp);
    return 0;
}
