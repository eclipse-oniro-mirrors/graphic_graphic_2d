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

#ifndef RS_LIVE_DIRECT_SCREEN_HELPER_H
#define RS_LIVE_DIRECT_SCREEN_HELPER_H

#include <memory>

#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {

class RSScreenRenderParams;

namespace DrawableV2 {
class RSScreenRenderNodeDrawable;
}

class RSLiveDirectScreenHelper {
public:
    RSLiveDirectScreenHelper() = default;
    ~RSLiveDirectScreenHelper() = default;

    // Handle surface lifecycle transitions when entering/exiting live direct mode
    static void HandleBufferLifecycle(
        DrawableV2::RSScreenRenderNodeDrawable& drawable, const RSScreenRenderParams& params);
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_SCREEN_HELPER_H
