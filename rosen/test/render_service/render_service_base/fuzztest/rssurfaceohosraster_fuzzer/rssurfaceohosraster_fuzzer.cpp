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

#include "rssurfaceohosraster_fuzzer.h"

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <memory>
#include <securec.h>
#include <unistd.h>
#include "surface_buffer_impl.h"

#include "platform/ohos/backend/rs_surface_frame_ohos_raster.h"

namespace OHOS {
namespace Rosen {
namespace {
const uint8_t DO_GET_CANVAS = 0;
const uint8_t DO_GET_SURFACE = 1;
const uint8_t DO_GET_BUFFER = 2;
const uint8_t DO_SET_DAMAGE_REGION = 3;
const uint8_t DO_GET_BUFFER_AGE = 4;
const uint8_t DO_GET_RELEASE_FENCE = 5;
const uint8_t DO_SET_RELEASE_FENCE = 6;
const uint8_t TARGET_SIZE = 7;

const uint8_t* g_data = nullptr;
size_t g_size = 0;
size_t g_pos;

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

bool Init(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    g_data = data;
    g_size = size;
    g_pos = 0;
    return true;
}
} // namespace

void DoGetCanvas()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);
    rsSurfaceFrameOhosRaster->GetCanvas();
}

void DoGetSurface()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);
    bool bufferMock = static_cast<bool>(GetData<uint8_t>());
    if (bufferMock) {
        auto bufferImpl = new SurfaceBufferImpl();
        bufferImpl->handle_ = new BufferHandle();
        bufferImpl->handle_->width = GetData<int32_t>();
        bufferImpl->handle_->height = GetData<int32_t>();
        rsSurfaceFrameOhosRaster->buffer_ = bufferImpl;
    }

    rsSurfaceFrameOhosRaster->GetSurface();
}

void DoGetBuffer()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);

    rsSurfaceFrameOhosRaster->GetBuffer();
}

void DoSetDamageRegion()
{
    int32_t widthOra = GetData<int32_t>();
    int32_t heightOra = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(widthOra, heightOra);

    int32_t left = GetData<int32_t>();
    int32_t top = GetData<int32_t>();
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    rsSurfaceFrameOhosRaster->SetDamageRegion(left, top, width, height);

    std::vector<RectI> rects;
    rsSurfaceFrameOhosRaster->SetDamageRegion(rects);
}

void DoGetBufferAge()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);

    rsSurfaceFrameOhosRaster->GetBufferAge();
}

void DoGetReleaseFence()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);

    rsSurfaceFrameOhosRaster->GetReleaseFence();
}

void DoSetReleaseFence()
{
    int32_t width = GetData<int32_t>();
    int32_t height = GetData<int32_t>();
    auto rsSurfaceFrameOhosRaster = std::make_shared<RSSurfaceFrameOhosRaster>(width, height);

    int32_t fence = GetData<int32_t>();
    rsSurfaceFrameOhosRaster->SetReleaseFence(fence);
}
} // namespace Rosen
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    /* Run your code on data */
    if (!OHOS::Rosen::Init(data, size)) {
        return 0;
    }
    uint8_t tarpos = OHOS::Rosen::GetData<uint8_t>() % OHOS::Rosen::TARGET_SIZE;
    switch (tarpos) {
        case OHOS::Rosen::DO_GET_CANVAS:
            OHOS::Rosen::DoGetCanvas();
            break;
        case OHOS::Rosen::DO_GET_SURFACE:
            OHOS::Rosen::DoGetSurface();
            break;
        case OHOS::Rosen::DO_GET_BUFFER:
            OHOS::Rosen::DoGetBuffer();
            break;
        case OHOS::Rosen::DO_SET_DAMAGE_REGION:
            OHOS::Rosen::DoSetDamageRegion();
            break;
        case OHOS::Rosen::DO_GET_BUFFER_AGE:
            OHOS::Rosen::DoGetBufferAge();
            break;
        case OHOS::Rosen::DO_GET_RELEASE_FENCE:
            OHOS::Rosen::DoGetReleaseFence();
            break;
        case OHOS::Rosen::DO_SET_RELEASE_FENCE:
            OHOS::Rosen::DoSetReleaseFence();
            break;
        default:
            return -1;
    }
    return 0;
}
