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

#include "pixelmapfromsurfaceid_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>

#include "surface_buffer.h"
#include "transaction/rs_interfaces.h"
#include "common/rs_common_def.h"

namespace OHOS {
namespace Rosen {

// Global RSInterfaces instance, initialized in LLVMFuzzerInitialize
RSInterfaces* g_rsInterfaces = nullptr;
// One allocated buffer reused by every run; allocating per run would make the fuzzer too slow.
sptr<SurfaceBuffer> g_surfaceBuffer = nullptr;

namespace {
constexpr int32_t BUFFER_WIDTH = 100;
constexpr int32_t BUFFER_HEIGHT = 100;
constexpr int32_t BUFFER_STRIDE_ALIGNMENT = 8;

void InitSurfaceBuffer()
{
    g_surfaceBuffer = SurfaceBuffer::Create();
    if (g_surfaceBuffer == nullptr) {
        return;
    }
    BufferRequestConfig config = {
        .width = BUFFER_WIDTH,
        .height = BUFFER_HEIGHT,
        .strideAlignment = BUFFER_STRIDE_ALIGNMENT,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    if (g_surfaceBuffer->Alloc(config) != GSERROR_OK) {
        g_surfaceBuffer = nullptr;
    }
}

void DoCreatePixelMapFromSurfaceBuffer(FuzzedDataProvider& fdp)
{
    // Sometimes pass a null buffer to cover the client-side check
    sptr<SurfaceBuffer> buffer = fdp.ConsumeBool() ? g_surfaceBuffer : nullptr;
    Rect srcRect;
    srcRect.x = fdp.ConsumeIntegral<int32_t>();
    srcRect.y = fdp.ConsumeIntegral<int32_t>();
    srcRect.w = fdp.ConsumeIntegral<int32_t>();
    srcRect.h = fdp.ConsumeIntegral<int32_t>();
    // Out-of-range values are allowed on purpose: RS must reject them
    auto transform = static_cast<GraphicTransformType>(fdp.ConsumeIntegral<int32_t>());
    bool transformEnabled = fdp.ConsumeBool();

    std::shared_ptr<Media::PixelMap> result =
        g_rsInterfaces->CreatePixelMapFromSurfaceBuffer(buffer, srcRect, transform, transformEnabled);
    (void)result;
}

} // namespace

} // namespace Rosen
} // namespace OHOS

/* Fuzzer environment initialization */
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    // Initialize RSInterfaces
    OHOS::Rosen::g_rsInterfaces = &OHOS::Rosen::RSInterfaces::GetInstance();
    OHOS::Rosen::InitSurfaceBuffer();
    return 0;
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (OHOS::Rosen::g_rsInterfaces == nullptr || data == nullptr) {
        return -1;
    }

    FuzzedDataProvider fdp(data, size);

    /* Run your code on data */
    OHOS::Rosen::DoCreatePixelMapFromSurfaceBuffer(fdp);

    return 0;
}
