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

#include "eglcore_fuzzer.h"

#include <cstddef>
#include <cstdlib>
#include <string>
#include <fuzzer/FuzzedDataProvider.h>

#include "egl_core.h"
#include "egl_defs.h"

namespace OHOS {
namespace {
#ifdef OPENGL_WRAPPER_ENABLE_GL4
constexpr char NEED_OPENGL_ENV[] = "NEED_OPENGL";
#endif

class ScopedWrapperHookState final {
public:
    ScopedWrapperHookState() : backup_(gWrapperHook)
    {
#ifdef OPENGL_WRAPPER_ENABLE_GL4
        const char* envValue = getenv(NEED_OPENGL_ENV);
        hasEnvValue_ = envValue != nullptr;
        if (hasEnvValue_) {
            envValue_ = envValue;
        }
#endif
    }

    ~ScopedWrapperHookState()
    {
        gWrapperHook = backup_;
#ifdef OPENGL_WRAPPER_ENABLE_GL4
        if (hasEnvValue_) {
            setenv(NEED_OPENGL_ENV, envValue_.c_str(), 1);
        } else {
            unsetenv(NEED_OPENGL_ENV);
        }
#endif
    }

private:
    EglWrapperDispatchTable backup_;
#ifdef OPENGL_WRAPPER_ENABLE_GL4
    bool hasEnvValue_ = false;
    std::string envValue_ {};
#endif
};

void ConfigureCoreState(FuzzedDataProvider& fdp)
{
    gWrapperHook.isLoad = fdp.ConsumeBool();
    gWrapperHook.useMesa = fdp.ConsumeBool();
#ifdef OPENGL_WRAPPER_ENABLE_GL4
    if (fdp.ConsumeBool()) {
        setenv(NEED_OPENGL_ENV, fdp.ConsumeBool() ? "1" : "0", 1);
    } else {
        unsetenv(NEED_OPENGL_ENV);
    }
#endif
}

void DoEglCoreInit(FuzzedDataProvider& fdp)
{
    ScopedWrapperHookState scopedState;
    ConfigureCoreState(fdp);
    (void)EglCoreInit();
    if (fdp.ConsumeBool()) {
        gWrapperHook.isLoad = true;
        (void)EglCoreInit();
    }
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);
    OHOS::DoEglCoreInit(fdp);
    return 0;
}
