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

#include "rscanvasdrawingnodecommand_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <securec.h>
#include <unistd.h>

#include "command/rs_canvas_drawing_node_command.h"
#include "common/rs_common_def.h"
#include "pipeline/rs_render_node_gc.h"

namespace OHOS {
namespace Rosen {
auto g_pid = getpid();
bool DoCanvasDrawingNodeCommand(FuzzedDataProvider& fdp)
{
    static RSContext context;
    NodeId nodeId = (static_cast<NodeId>(g_pid) << 32);
    bool isTextureExportNode = fdp.ConsumeBool();
    int32_t width = fdp.ConsumeIntegral<int32_t>();
    int32_t height = fdp.ConsumeIntegral<int32_t>();
    uint32_t resetSurfaceIndex = fdp.ConsumeIntegral<uint32_t>();

    RSCanvasDrawingNodeCommandHelper::Create(context, nodeId, isTextureExportNode);
    RSCanvasDrawingNodeCommandHelper::ResetSurface(context, nodeId, width, height, resetSurfaceIndex);
    context.GetMutableNodeMap().FilterNodeByPid(getpid(), true);
    RSRenderNodeGC::Instance().ReleaseNodeMemory(true);
    return true;
}
} // namespace Rosen
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::Rosen::DoCanvasDrawingNodeCommand(fdp);
    return 0;
}
