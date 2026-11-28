/*
 * Copyright (c) 2024 HUA[REPLACED] Device Co., Ltd.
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

#include "rssurfaceframeohosgl_fuzzer.h"

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <memory>
#include <securec.h>
#include <unistd.h>

#include "platform/common/rs_system_properties.h"
#include "platform/ohos/backend/rs_surface_frame_ohos_gl.h"
#ifdef RS_ENABLE_VK
#include "vulkan_context/rs_vulkan_context.h"
#endif
#include "render_context/render_context.h"
namespace OHOS {
namespace Rosen {

namespace {
auto g_rsSurfaceFrameOhosGl = std::make_shared<RSSurfaceFrameOhosGl>(1, 1);
std::shared_ptr<RenderContext> g_context;
const uint8_t* g_data = nullptr;
size_t g_size = 0;
size_t g_pos;
} // namespace

template<class T>
T GetData()
{
    T object {};
    size_t objectSize = sizeof(object);
    if (g_data == nullptr || objectSize > g_size - g_pos) {
        return object;
    }
    errno_t ret = memcpy_s(&object, objectSize, g_data + g_pos, objectSize);
    if (ret != EOK) {
        return {};
    }
    g_pos += objectSize;
    return object;
}
bool DoSetDamageRegion(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    int32_t left = GetData<int32_t>();
    int32_t top = GetData<int32_t>();
    int32_t width1 = GetData<int32_t>();
    int32_t height1 = GetData<int32_t>();

    g_rsSurfaceFrameOhosGl->SetDamageRegion(left, top, width1, height1);

    std::vector<RectI> rects;
    g_rsSurfaceFrameOhosGl->SetDamageRegion(rects);

    return true;
}
bool DoSetReleaseFence(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    int32_t fence = GetData<int32_t>();
    g_rsSurfaceFrameOhosGl->SetReleaseFence(fence);
    return true;
}
void InitRenderContext()
{
    g_context = RenderContext::Create();
#if (defined RS_ENABLE_GL) || (defined RS_ENABLE_VK)
#ifdef RS_ENABLE_GL
    if (RSSystemProperties::GetGpuApiType() == GpuApiType::OPENGL) {
        g_context->Init();
    }
#endif
#ifdef RS_ENABLE_VK
    if (RSSystemProperties::GetGpuApiType() == GpuApiType::VULKAN ||
        RSSystemProperties::GetGpuApiType() == GpuApiType::DDGR) {
        g_context->SetUpGpuContext();
    } else {
        g_context->SetUpGpuContext();
    }
#else
    g_context->SetUpGpuContext();
#endif
#endif // RS_ENABLE_GL || RS_ENABLE_VK
    g_rsSurfaceFrameOhosGl->SetRenderContext(g_context);
}
void ReleaseRenderContext()
{
    g_rsSurfaceFrameOhosGl->SetRenderContext(nullptr);
#if defined(RS_ENABLE_VK)
    g_context->AbandonContext();
    if (RSSystemProperties::GetGpuApiType() == GpuApiType::VULKAN ||
        RSSystemProperties::GetGpuApiType() == GpuApiType::DDGR) {
        g_context->drGPUContext_->ReleaseResourcesAndAbandonContext();
        g_context->drGPUContext_ = nullptr;
    }
#endif
    g_context = nullptr;
}
} // namespace Rosen
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::Rosen::InitRenderContext();

    // initialize
    OHOS::Rosen::g_data = data;
    OHOS::Rosen::g_size = size;
    OHOS::Rosen::g_pos = 0;

    /* Run your code on data */
    OHOS::Rosen::DoSetDamageRegion(data, size); // SetDamageRegion
    OHOS::Rosen::DoSetReleaseFence(data, size); // SetReleaseFence
    OHOS::Rosen::ReleaseRenderContext();

    return 0;
}
