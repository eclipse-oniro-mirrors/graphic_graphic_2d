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

#include "feature/layer/rs_render_group_manager.h"

#include "feature/layer/rs_layer_cache_manager.h"

namespace OHOS {
namespace Rosen {
RSRenderGroupManager& RSRenderGroupManager::Instance()
{
    static RSRenderGroupManager instance;
    return instance;
}

void RSRenderGroupManager::Sync()
{
#ifdef SUBTREE_PARALLEL_ENABLE
    RSLayerCacheManager::Instance().SyncRenderGroupTree(renderGroupTree_);
#endif
}
} // namespace Rosen
} // namespace OHOS