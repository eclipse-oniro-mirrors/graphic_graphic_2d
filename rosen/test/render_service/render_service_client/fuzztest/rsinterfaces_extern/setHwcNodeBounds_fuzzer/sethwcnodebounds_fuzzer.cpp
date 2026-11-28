/*
 * Copyright (c) 2025 HUA[REPLACED] Device Co., Ltd.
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

#include "sethwcnodebounds_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "transaction/rs_interfaces.h"

namespace OHOS {
namespace Rosen {

// Global RSInterfaces instance, initialized in LLVMFuzzerInitialize
std::shared_ptr<RSRenderInterface> g_rsRenderInterfaces = nullptr;

namespace {
void DoSetHwcNodeBounds(FuzzedDataProvider& fdp)
{
    // Construct parameters from fuzz data
    uint64_t rsNodeId = fdp.ConsumeIntegral<uint64_t>();
    float positionX = fdp.ConsumeFloatingPoint<float>();
    float positionY = fdp.ConsumeFloatingPoint<float>();
    float positionZ = fdp.ConsumeFloatingPoint<float>();
    float positionW = fdp.ConsumeFloatingPoint<float>();

    // Call the interface
    bool result = g_rsRenderInterfaces->SetHwcNodeBounds(rsNodeId, positionX, positionY, positionZ, positionW);
    (void)result;
}

} // namespace

} // namespace Rosen
} // namespace OHOS

/* Fuzzer environment initialization */
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    // Initialize RSInterfaces
    // Pre-initialize RSInterfaces singleton to avoid runtime initialization overhead
    auto screenId = OHOS::Rosen::RSInterfaces::GetInstance().GetDefaultScreenId();
    auto connectToRender =
        OHOS::Rosen::RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    OHOS::Rosen::g_rsRenderInterfaces = std::make_shared<OHOS::Rosen::RSRenderInterface>(connectToRender);
    return 0;
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (OHOS::Rosen::g_rsRenderInterfaces == nullptr || data == nullptr) {
        return -1;
    }

    FuzzedDataProvider fdp(data, size);

    /* Run your code on data */
    OHOS::Rosen::DoSetHwcNodeBounds(fdp);

    return 0;
}
