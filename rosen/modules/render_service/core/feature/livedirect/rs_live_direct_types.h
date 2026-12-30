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

#ifndef RS_LIVE_DIRECT_TYPES_H
#define RS_LIVE_DIRECT_TYPES_H

#include <cstdint>

#include "common/rs_common_def.h"
#include "common/rs_live_direct_def.h"
#include "screen_manager/screen_types.h"

namespace OHOS {
namespace Rosen {

enum class RSLiveDirectState : uint32_t {
    STATE_IDLE = 0,
    STATE_ACTIVE = 1,
    STATE_EXITING = 2,
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_LIVE_DIRECT_TYPES_H
