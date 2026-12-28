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
#ifndef GRAPHIC_DLSYM_MOCK_H
#define GRAPHIC_DLSYM_MOCK_H

#include <cstddef>
#include <cstdint>

namespace OHOS {
namespace Rosen {

extern bool g_handleEventFuncNull;
extern bool g_preValidateFuncNull;
extern bool g_dlopenNull;

// Distortion correction realpath control: null makes realpath fail, untrusted makes it resolve
// to a path outside /system/ so the trust check in LoadPlugin rejects it.
extern bool g_realpathNull;
extern bool g_realpathUntrusted;

// Distortion correction plugin symbols resolved by the mocked dlsym.
// Each switch makes the corresponding symbol resolve to nullptr so the
// "missing symbol" branch of RSDistortionCorrectionManager::LoadPlugin can be driven.
extern bool g_pluginLoadSymbolNull;
extern bool g_pluginUpdateSymbolNull;
extern bool g_pluginProcSymbolNull;
extern bool g_pluginQuerySymbolNull;
// Return values reported by the mocked plugin entry points.
extern int32_t g_pluginOnLoadRet;
extern int32_t g_pluginProcRet;
extern bool g_pluginQueryRet;
extern int32_t g_pluginParamUpdateRet;
// Number of times the mocked PluginOnLoad was invoked.
extern size_t g_pluginOnLoadCount;
}  // namespace Rosen
}  // namespace OHOS
#endif // GRAPHIC_DLSYM_MOCK_H