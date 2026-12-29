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

#ifndef RS_LIVE_DIRECT_SERVICE_H
#define RS_LIVE_DIRECT_SERVICE_H

#include <surface.h>

#include "common/rs_common_def.h"
#include "feature/livedirect/rs_live_direct_types.h"
#include "pipeline/rs_screen_render_node.h"

namespace OHOS {
namespace Rosen {

class RSLiveDirectChannel;

class RSLiveDirectService {
public:
    static RSLiveDirectService& Instance();

    // IPC entry points — run on the main thread via PostSyncTask.
    int32_t Enter(ScreenId screenId, const RSLiveDirectConfig& config, sptr<Surface>& producerSurface);
    int32_t Exit(ScreenId screenId);
    int32_t SetRotation(ScreenId screenId, int32_t rotation);

    // Called from DestroyScreenNode (main thread) to release channel/pending/Dfx.
    void OnScreenDestroyed(const std::shared_ptr<RSScreenRenderNode>& screenNode);

private:
    RSLiveDirectService() = default;
    ~RSLiveDirectService() = default;

    RSLiveDirectService(const RSLiveDirectService&) = delete;
    RSLiveDirectService& operator=(const RSLiveDirectService&) = delete;

    std::shared_ptr<RSScreenRenderNode> FindScreenNode(ScreenId screenId) const;

    int32_t EnterOnMainThread(ScreenId screenId, const RSLiveDirectConfig& config, sptr<Surface>& producerSurface);
    int32_t ExitOnMainThread(ScreenId screenId);
    int32_t SetRotationOnMainThread(ScreenId screenId, int32_t rotation);

    // Forward SetSkipDelay to RSComposerClientManager via RSUniRenderThread.
    // Called on main thread (ProcessPendingRequests context).
    void ApplySkipDelay(ScreenId screenId, bool skipDelay);

    friend class RSLiveDirectServiceTest;
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_SERVICE_H
