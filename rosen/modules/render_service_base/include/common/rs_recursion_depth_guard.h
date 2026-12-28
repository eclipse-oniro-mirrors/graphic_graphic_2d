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

#ifndef ROSEN_RENDER_SERVICE_BASE_COMMON_RS_RECURSION_DEPTH_GUARD_H
#define ROSEN_RENDER_SERVICE_BASE_COMMON_RS_RECURSION_DEPTH_GUARD_H

#include <cstdint>
#include <limits>

namespace OHOS {
namespace Rosen {

class RSRecursionDepthGuard {
public:
    explicit RSRecursionDepthGuard(int32_t maxDepth) : maxDepth_(maxDepth < 1 ? 1 : maxDepth)
    {
        if (depth_ < std::numeric_limits<int32_t>::max()) {
            ++depth_;
        }
    }
    ~RSRecursionDepthGuard()
    {
        if (depth_ > 0) {
            --depth_;
        }
    }
    RSRecursionDepthGuard(const RSRecursionDepthGuard&) = delete;
    RSRecursionDepthGuard& operator=(const RSRecursionDepthGuard&) = delete;
    RSRecursionDepthGuard(RSRecursionDepthGuard&&) = delete;
    RSRecursionDepthGuard& operator=(RSRecursionDepthGuard&&) = delete;

    bool ExceedsLimit() const
    {
        return depth_ >= maxDepth_;
    }
    int32_t GetDepth() const
    {
        return depth_;
    }
    int32_t GetMaxDepth() const
    {
        return maxDepth_;
    }

private:
    static inline thread_local int32_t depth_ = 0;
    int32_t maxDepth_;
};
} // namespace Rosen
} // namespace OHOS

#endif // ROSEN_RENDER_SERVICE_BASE_COMMON_RS_RECURSION_DEPTH_GUARD_H
