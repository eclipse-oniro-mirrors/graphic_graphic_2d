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

#include "feature/livedirect/rs_live_direct_screen_helper.h"

#include "drawable/rs_screen_render_node_drawable.h"
#include "params/rs_screen_render_params.h"
#include "platform/common/rs_log.h"

namespace OHOS {
namespace Rosen {

void RSLiveDirectScreenHelper::HandleBufferLifecycle(
    DrawableV2::RSScreenRenderNodeDrawable& drawable, const RSScreenRenderParams& params)
{
    bool isLiveDirectCommit = params.IsLiveDirectMode();
    bool isSurfaceCreated = drawable.IsSurfaceCreated();

    if (isLiveDirectCommit && isSurfaceCreated) {
        // Entering live direct mode: release ScreenDrawable buffer
        // OnDraw will take the live direct path (create layer from channel, skip GPU rendering)
        RS_LOGI("RSLiveDirectScreenHelper::HandleBufferLifecycle releasing surface for live direct mode");
        drawable.ForceReleaseSurface();
    }
}

} // namespace Rosen
} // namespace OHOS
