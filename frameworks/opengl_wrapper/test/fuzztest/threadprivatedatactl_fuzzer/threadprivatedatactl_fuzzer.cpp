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

#include "threadprivatedatactl_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#include <EGL/egl.h>

#include "egl_defs.h"
#include "thread_private_data_ctl.h"

namespace OHOS {
namespace {
constexpr uint8_t TARGET_SIZE = 6;
constexpr uint64_t HANDLE_MASK = 0x7fffffffffffffffULL;

uintptr_t MakeHandle(uint64_t rawValue)
{
    return static_cast<uintptr_t>((rawValue & HANDLE_MASK) | 1ULL);
}

void DoGetPrivateData(FuzzedDataProvider& fdp)
{
    ThreadPrivateDataCtl::SetError(fdp.ConsumeIntegral<EGLint>());
    if (fdp.ConsumeBool()) {
        ThreadPrivateDataCtl::SetContext(reinterpret_cast<EGLContext>(MakeHandle(fdp.ConsumeIntegral<uint64_t>())));
    }
    (void)ThreadPrivateDataCtl::GetPrivateData();
}

void DoGetError(FuzzedDataProvider& fdp)
{
    ThreadPrivateDataCtl::SetError(fdp.ConsumeIntegral<EGLint>());
    if (fdp.ConsumeBool()) {
        (void)ThreadPrivateDataCtl::GetPrivateData();
    }
    (void)ThreadPrivateDataCtl::GetError();
}

void DoSetContext(FuzzedDataProvider& fdp)
{
    ThreadPrivateDataCtl::SetContext(reinterpret_cast<EGLContext>(MakeHandle(fdp.ConsumeIntegral<uint64_t>())));
    (void)ThreadPrivateDataCtl::GetContext();
}

void DoSetGlHookTable(FuzzedDataProvider& fdp)
{
    if (fdp.ConsumeBool()) {
        ThreadPrivateDataCtl::SetGlHookTable(&gGlHookNoContext);
    }
    (void)ThreadPrivateDataCtl::GetGlHookTable();
}

void DoClearPrivateData(FuzzedDataProvider& fdp)
{
    if (fdp.ConsumeBool()) {
        ThreadPrivateDataCtl::SetContext(reinterpret_cast<EGLContext>(MakeHandle(fdp.ConsumeIntegral<uint64_t>())));
    }
    ThreadPrivateDataCtl::ClearPrivateData();
}

void DoGetGlHookTableKey(FuzzedDataProvider& fdp)
{
    if (fdp.ConsumeBool()) {
        ThreadPrivateDataCtl::SetGlHookTable(&gGlHookNoContext);
    }
    (void)ThreadPrivateDataCtl::GetGlHookTableKey();
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);
    switch (fdp.ConsumeIntegralInRange<uint8_t>(0, OHOS::TARGET_SIZE - 1)) {
        case 0:
            OHOS::DoGetPrivateData(fdp);
            break;
        case 1:
            OHOS::DoGetError(fdp);
            break;
        case 2:
            OHOS::DoSetContext(fdp);
            break;
        case 3:
            OHOS::DoSetGlHookTable(fdp);
            break;
        case 4:
            OHOS::DoClearPrivateData(fdp);
            break;
        default:
            OHOS::DoGetGlHookTableKey(fdp);
            break;
    }
    return 0;
}
