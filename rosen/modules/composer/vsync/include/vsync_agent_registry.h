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

#ifndef VSYNC_VSYNC_AGENT_REGISTRY_H
#define VSYNC_VSYNC_AGENT_REGISTRY_H

#include <atomic>
#include <refbase.h>
#include "ivsync_manager_agent.h"

namespace OHOS {
namespace Rosen {

class VsyncAgentRegistry {
public:
    static VsyncAgentRegistry& GetInstance();

    void SetMultiScreenVsyncEnabled(bool enabled);
    bool IsMultiScreenVsyncEnabled() const;

    void SetAgent(const sptr<IVSyncManagerAgent>& agent);
    sptr<IVSyncManagerAgent> GetAgent() const;

    VsyncAgentRegistry(const VsyncAgentRegistry&) = delete;
    VsyncAgentRegistry& operator=(const VsyncAgentRegistry&) = delete;

private:
    VsyncAgentRegistry() = default;
    ~VsyncAgentRegistry() = default;

    // Written once during RS process initialization before any concurrent readers.
    bool multiScreenVsyncEnabled_ = false;
    sptr<IVSyncManagerAgent> agent_;
};

} // namespace Rosen
} // namespace OHOS

#endif // VSYNC_VSYNC_AGENT_REGISTRY_H
