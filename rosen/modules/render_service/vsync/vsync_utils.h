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

#ifndef RS_VSYNC_UTILS_H
#define RS_VSYNC_UTILS_H

#include "screen_manager/screen_types.h"

namespace OHOS {
namespace Rosen {

struct DVSyncFeatureParam;

class RSVsyncUtils {
public:
    static DVSyncFeatureParam InitDVSyncParams(bool isMultiProcessMode = false);
    static bool IsHgmManagedScreen(ScreenId screenId);
};

} // namespace Rosen
} // namespace OHOS

#endif // RS_VSYNC_UTILS_H
