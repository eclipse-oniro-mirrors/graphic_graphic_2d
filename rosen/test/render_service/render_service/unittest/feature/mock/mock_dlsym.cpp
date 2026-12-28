/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <climits>
#include <map>
#include <securec.h>
#include <vector>
#include "mock_dlsym.h"

#include "feature/hwc/rs_uni_hwc_prevalidate_util.h"

namespace OHOS {
namespace Rosen {

bool g_handleEventFuncNull = false;
bool g_preValidateFuncNull = false;
bool g_dlopenNull = false;

bool g_realpathNull = false;
bool g_realpathUntrusted = false;

bool g_pluginLoadSymbolNull = false;
bool g_pluginUpdateSymbolNull = false;
bool g_pluginProcSymbolNull = false;
bool g_pluginQuerySymbolNull = false;
int32_t g_pluginOnLoadRet = 0;
int32_t g_pluginProcRet = 0;
bool g_pluginQueryRet = true;
int32_t g_pluginParamUpdateRet = 0;
size_t g_pluginOnLoadCount = 0;

int32_t MockHandleEventFunc(uint32_t devId, uint32_t eventId, const std::vector<int32_t>& eventData)
{
    return 0;
}

// The mocked plugin entry points below use opaque signatures on purpose: dlsym only hands out
// an address and the production code reinterpret_casts it, so the exact parameter types here
// do not matter as long as the calling convention matches the real plugin.
int32_t MockPluginOnLoad(const void* hostApi)
{
    // A plugin that receives no host API table cannot log, mirror the real contract.
    if (hostApi == nullptr) {
        return 1;
    }
    g_pluginOnLoadCount++;
    return g_pluginOnLoadRet;
}

int32_t MockPluginRenderParamUpdate(uint64_t screenId, const uint8_t* data, size_t size)
{
    return g_pluginParamUpdateRet;
}

int32_t MockPluginDistortionProc(const void* ops, uint64_t screenId, uint32_t width, uint32_t height)
{
    return g_pluginProcRet;
}

bool MockPluginDistortionQuery(uint64_t screenId)
{
    return g_pluginQueryRet;
}

// V2_1 entry point resolved via dlsym("RequestLayerStrategyWithOpr");
// signature must match PreValidateFunc exactly.
int32_t MockPreValidateFunc(uint32_t,
    const std::vector<RequestLayerInfo>&, std::map<uint64_t, LayerStrategyWithOpr>&)
{
    return 0;
}

int32_t MockInitFunc()
{
    return 0;
}

// Interposes the libc realpath symbol, so the lowercase name is mandatory.
// NOLINTNEXTLINE(readability-identifier-naming)
extern "C" char *realpath(const char *path, char *resolved)
{
    if (g_realpathNull) {
        return nullptr;
    }
    const char* resolvedPath = g_realpathUntrusted ? "/data/libiao_rs_plugin.so" : path;
    // resolved is PATH_MAX-sized per the realpath contract; strcpy_s keeps the copy bounded.
    if (strcpy_s(resolved, PATH_MAX, resolvedPath) != EOK) {
        return nullptr;
    }
    return resolved;
}

extern "C" void *dlopen(const char *filename, int flag)
{
    if (g_dlopenNull) {
        return nullptr;
    }
    return reinterpret_cast<void *>(0x1);
}

extern "C" char *dlerror()
{
    return const_cast<char *>("mock dlerror");
}

extern "C" int dlclose(void *handle)
{
    return 0;
}

extern "C" void *dlsym(void *handle, const char *symbol)
{
    std::string strSymbol(symbol);
    if (strSymbol == "HandleHWCEvent") {
        if (g_handleEventFuncNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockHandleEventFunc);
    }
    if (strSymbol == "RequestLayerStrategy") {
        if (g_preValidateFuncNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockHandleEventFunc);
    }
    if (strSymbol == "RequestLayerStrategyWithOpr") {
        if (g_preValidateFuncNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockPreValidateFunc);
    }
    if (strSymbol == "InitPrevalidate") {
        return reinterpret_cast<void *>(MockInitFunc);
    }
    if (strSymbol == "PluginOnLoad") {
        if (g_pluginLoadSymbolNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockPluginOnLoad);
    }
    if (strSymbol == "PluginRenderParamUpdate") {
        if (g_pluginUpdateSymbolNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockPluginRenderParamUpdate);
    }
    if (strSymbol == "PluginDistortionProc") {
        if (g_pluginProcSymbolNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockPluginDistortionProc);
    }
    if (strSymbol == "PluginDistortionQuery") {
        if (g_pluginQuerySymbolNull) {
            return nullptr;
        }
        return reinterpret_cast<void *>(MockPluginDistortionQuery);
    }
    return nullptr;
}
}  // namespace Rosen
}  // namespace OHOS