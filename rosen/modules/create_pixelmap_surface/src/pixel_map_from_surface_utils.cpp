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

#include "pixel_map_from_surface_utils.h"

#include <unistd.h>

namespace OHOS {
namespace Rosen {
namespace {
constexpr int32_t BYTES_8BIT = 1;
constexpr int32_t BYTES_16BIT = 2;
constexpr int32_t BYTES_32BIT = 4;
constexpr int32_t BYTES_64BIT = 8;
constexpr int64_t YUV420_CHROMA_SUBSAMPLING = 2;
} // namespace

// Supported formats are those this module can convert. RGBA_1010108 and FP16 are left out: neither the
// Vulkan nor the GL path maps them, and the display HDI pixel size of RGBA_1010108 is not confirmed.
// Other formats have no layout rule here and are rejected rather than imported with an unchecked size.
PixelFormatLayout GetPixelFormatLayout(int32_t format)
{
    switch (format) {
        case GRAPHIC_PIXEL_FMT_RGBA_8888:
        case GRAPHIC_PIXEL_FMT_RGBX_8888:
        case GRAPHIC_PIXEL_FMT_BGRA_8888:
        case GRAPHIC_PIXEL_FMT_BGRX_8888:
        case GRAPHIC_PIXEL_FMT_RGBA_1010102:
            return { BYTES_32BIT, false };
        case GRAPHIC_PIXEL_FMT_RGBA16_FLOAT:
            return { BYTES_64BIT, false };
        case GRAPHIC_PIXEL_FMT_RGB_565:
            return { BYTES_16BIT, false };
        case GRAPHIC_PIXEL_FMT_YCBCR_420_SP:
        case GRAPHIC_PIXEL_FMT_YCRCB_420_SP:
        case GRAPHIC_PIXEL_FMT_YCBCR_420_P:
        case GRAPHIC_PIXEL_FMT_YCRCB_420_P:
            return { BYTES_8BIT, true };
        case GRAPHIC_PIXEL_FMT_YCBCR_P010:
        case GRAPHIC_PIXEL_FMT_YCRCB_P010:
            return { BYTES_16BIT, true };
        default:
            return {};
    }
}

// lseek(SEEK_END) is used instead of fstat because it works for dma-buf and needs no getattr
// permission; the file offset it moves is not used by dma-buf consumers.
int64_t GetFdAllocationSize(int fd)
{
    if (fd < 0) {
        return -1;
    }
    off_t size = ::lseek(fd, 0, SEEK_END);
    return size > 0 ? static_cast<int64_t>(size) : -1;
}

// BufferHandle geometry and format come from the buffer producer, which may run in another
// process. The GPU sizes the imported image from width, height and format, so the minimum
// layout of that format must fit in size, and size must fit in the real allocation.
bool IsBufferLayoutWithinSize(const BufferLayoutInfo& info, int64_t allocationSize)
{
    const PixelFormatLayout layout = GetPixelFormatLayout(info.format);
    if (layout.bytesPerPixel == 0 || info.width <= 0 || info.height <= 0 || info.stride <= 0 ||
        info.size <= 0 || allocationSize <= 0) {
        return false;
    }
    // A YUV420 chroma row holds ceil(width / 2) samples of two components, so an odd width needs one more pixel.
    int64_t minWidth = static_cast<int64_t>(info.width);
    if (layout.hasHalfHeightChroma) {
        minWidth = (minWidth + 1) / YUV420_CHROMA_SUBSAMPLING * YUV420_CHROMA_SUBSAMPLING;
    }
    const int64_t minStride = minWidth * static_cast<int64_t>(layout.bytesPerPixel);
    const int64_t firstPlaneSize = static_cast<int64_t>(info.height) * static_cast<int64_t>(info.stride);
    if (info.stride < minStride || firstPlaneSize > info.size || info.size > allocationSize) {
        return false;
    }
    if (!layout.hasHalfHeightChroma) {
        return true;
    }
    // firstPlaneSize <= size <= INT32_MAX here, so the sum below cannot overflow int64_t
    const int64_t chromaRows =
        (static_cast<int64_t>(info.height) + YUV420_CHROMA_SUBSAMPLING - 1) / YUV420_CHROMA_SUBSAMPLING;
    return firstPlaneSize + chromaRows * static_cast<int64_t>(info.stride) <= info.size;
}
} // namespace Rosen
} // namespace OHOS
