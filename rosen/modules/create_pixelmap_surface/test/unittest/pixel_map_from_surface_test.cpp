/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "pixel_map_from_surface.h"
#include "pixel_map_from_surface_utils.h"
#include <gtest/gtest.h>
#include <limits>
#include <sys/mman.h>
#include <unistd.h>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class PixelMapFromSurfaceTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
};

void PixelMapFromSurfaceTest::SetUpTestCase() {}

void PixelMapFromSurfaceTest::TearDownTestCase() {}

namespace {
/*
* Function: CreatePixelMapFromSurfaceBuffer001
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. call CreatePixelMapFromSurfaceBuffer with nullptr suface and should return nullptr
    2. call CreatePixelMapFromSurfaceBuffer with incorrect rect.left and should return nullptr
    3. call CreatePixelMapFromSurfaceBuffer with incorrect rect.top and should return nullptr
    4. call CreatePixelMapFromSurfaceBuffer with incorrect rect.width and should return nullptr
    5. call CreatePixelMapFromSurfaceBuffer with incorrect rect.height and should return nullptr
    6. call CreatePixelMapFromSurfaceBuffer without GPUContext and should return nullptr
 */
HWTEST_F(PixelMapFromSurfaceTest, CreatePixelMapFromSurfaceBuffer001, Function | MediumTest| Level3)
{
    OHOS::Media::Rect srcRect = {0, 0, 100, 100};
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(nullptr, srcRect), nullptr);
    sptr<SurfaceBuffer> surfaceBuffer = nullptr;
    ASSERT_EQ(surfaceBuffer, nullptr);
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect), nullptr);
    surfaceBuffer = SurfaceBuffer::Create().GetRefPtr();
    ASSERT_NE(surfaceBuffer, nullptr);
    srcRect = {-1, 0, 100, 100};
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect), nullptr);
    srcRect = {0, -1, 100, 100};
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect), nullptr);
    srcRect = {0, 0, 0, 100};
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect), nullptr);
    srcRect = {0, 0, 100, 0};
    ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect), nullptr);
}

/*
* Function: CreatePixelMapFromSurfaceBuffer002
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. allocate a valid buffer and call CreatePixelMapFromSurfaceBuffer with every transform type,
       with rotation enabled and disabled
    2. it should return nullptr because this process is not render_service and has no shared GPUContext
 */
HWTEST_F(PixelMapFromSurfaceTest, CreatePixelMapFromSurfaceBuffer002, Function | MediumTest| Level3)
{
    BufferRequestConfig requestConfig = {
        .width = 100,
        .height = 100,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    sptr<SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
    ASSERT_NE(surfaceBuffer, nullptr);
    ASSERT_EQ(surfaceBuffer->Alloc(requestConfig), OHOS::GSERROR_OK);
    OHOS::Media::Rect srcRect = {0, 0, 100, 100};
    for (int32_t type = GraphicTransformType::GRAPHIC_ROTATE_NONE;
        type < GraphicTransformType::GRAPHIC_ROTATE_BUTT; type++) {
        auto transform = static_cast<GraphicTransformType>(type);
        ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect, true, transform), nullptr);
        ASSERT_EQ(OHOS::Rosen::CreatePixelMapFromSurfaceBuffer(surfaceBuffer, srcRect, false, transform), nullptr);
    }
}

/*
* Function: IsSrcRectValid
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. accept a rect that exactly matches the SurfaceBuffer bounds
    2. reject rects that cross the right or bottom bounds
    3. reject invalid SurfaceBuffer dimensions and invalid rect dimensions
 */
HWTEST_F(PixelMapFromSurfaceTest, IsSrcRectValid001, Function | MediumTest| Level3)
{
    constexpr int32_t bufferWidth = 100;
    constexpr int32_t bufferHeight = 100;

    ASSERT_TRUE(IsSrcRectValid(
        bufferWidth, bufferHeight, OHOS::Media::Rect {0, 0, bufferWidth, bufferHeight}));
    ASSERT_FALSE(IsSrcRectValid(
        bufferWidth, bufferHeight, OHOS::Media::Rect {1, 0, bufferWidth, bufferHeight}));
    ASSERT_FALSE(IsSrcRectValid(
        bufferWidth, bufferHeight, OHOS::Media::Rect {0, 1, bufferWidth, bufferHeight}));
    ASSERT_FALSE(IsSrcRectValid(0, bufferHeight, OHOS::Media::Rect {0, 0, 1, 1}));
    ASSERT_FALSE(IsSrcRectValid(bufferWidth, bufferHeight, OHOS::Media::Rect {0, 0, 0, 1}));
    ASSERT_FALSE(IsSrcRectValid(bufferWidth, bufferHeight,
        OHOS::Media::Rect {std::numeric_limits<int32_t>::max(), 0, 1, 1}));
}

/*
* Function: GetFdAllocationSize
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. return -1 for an invalid fd
    2. return the real size of a memfd, independent of the current file offset
    3. return -1 for an empty memfd
 */
HWTEST_F(PixelMapFromSurfaceTest, GetFdAllocationSize001, Function | MediumTest| Level3)
{
    constexpr off_t memfdSize = 4096 * 4;
    ASSERT_EQ(GetFdAllocationSize(-1), -1);

    int fd = memfd_create("pixel_map_from_surface_test", MFD_CLOEXEC);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(GetFdAllocationSize(fd), -1);
    ASSERT_EQ(ftruncate(fd, memfdSize), 0);
    ASSERT_EQ(GetFdAllocationSize(fd), static_cast<int64_t>(memfdSize));
    ASSERT_EQ(GetFdAllocationSize(fd), static_cast<int64_t>(memfdSize));
    close(fd);
}

/*
* Function: IsBufferLayoutWithinSize
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. accept a genuine RGBA_8888 layout, a padded stride and a larger real allocation
    2. reject a handle whose height was raised while size was left unchanged
    3. reject a handle whose height and size were both raised consistently
    4. reject an RGBA stride counted in pixels instead of bytes
    5. reject a layout larger than size even when both fit in the real allocation
    6. reject invalid geometry, unknown allocation size and 32-bit overflow inputs
 */
HWTEST_F(PixelMapFromSurfaceTest, IsBufferLayoutWithinSize001, Function | MediumTest| Level3)
{
    constexpr int32_t fmt = GRAPHIC_PIXEL_FMT_RGBA_8888;
    constexpr int32_t width = 1024;
    constexpr int32_t height = 1024;
    constexpr int32_t forgedHeight = 1536;
    constexpr int32_t stride = width * 4;
    constexpr int32_t paddedStride = stride + 64;
    constexpr int32_t size = stride * height;
    constexpr int32_t forgedSize = stride * forgedHeight;
    constexpr int64_t allocation = size;
    constexpr int64_t largeAllocation = static_cast<int64_t>(size) * 2;
    constexpr int32_t maxInt = std::numeric_limits<int32_t>::max();

    ASSERT_TRUE(IsBufferLayoutWithinSize({ fmt, width, height, stride, size }, allocation));
    ASSERT_TRUE(IsBufferLayoutWithinSize({ fmt, width, height, stride, size }, largeAllocation));
    ASSERT_TRUE(IsBufferLayoutWithinSize({ fmt, width, height, paddedStride, paddedStride * height },
        static_cast<int64_t>(paddedStride) * height));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, forgedHeight, stride, size }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, forgedHeight, stride, forgedSize }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, forgedHeight, width, size }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, forgedHeight, stride, size }, largeAllocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, height, stride, size }, allocation - 1));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, height, stride - 1, size }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, 0, height, stride, size }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, -1, stride, size }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, height, stride, 0 }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, height, stride, size }, -1));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, width, maxInt, maxInt, maxInt }, allocation));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ fmt, maxInt, height, maxInt, maxInt }, allocation));
}

/*
* Function: IsBufferLayoutWithinSize
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. accept genuine NV12, odd-height NV12 and P010 layouts
    2. reject an RGBA-sized buffer whose format was changed to NV12
    3. reject NV12 when size does not cover the rounded-up chroma rows
    4. reject unsupported formats even when their geometry would fit
    5. for an odd width, require the stride to cover the rounded-up chroma row of NV12 and P010
 */
HWTEST_F(PixelMapFromSurfaceTest, IsBufferLayoutWithinSize002, Function | MediumTest| Level3)
{
    constexpr int32_t nv12 = GRAPHIC_PIXEL_FMT_YCBCR_420_SP;
    constexpr int32_t width = 1024;
    constexpr int32_t height = 1024;
    constexpr int32_t oddHeight = 1025;
    constexpr int32_t chromaRowsOdd = 513;
    constexpr int32_t nv12Size = width * height * 3 / 2;
    constexpr int32_t nv12OddSize = width * (oddHeight + chromaRowsOdd);
    constexpr int32_t p010Stride = width * 2;
    constexpr int32_t p010Size = p010Stride * height * 3 / 2;
    constexpr int32_t rgbaStride = width * 4;
    constexpr int32_t rgbaSize = rgbaStride * height;

    ASSERT_TRUE(IsBufferLayoutWithinSize({ nv12, width, height, width, nv12Size }, nv12Size));
    ASSERT_TRUE(IsBufferLayoutWithinSize({ nv12, width, oddHeight, width, nv12OddSize }, nv12OddSize));
    ASSERT_TRUE(IsBufferLayoutWithinSize(
        { GRAPHIC_PIXEL_FMT_YCBCR_P010, width, height, p010Stride, p010Size }, p010Size));
    ASSERT_FALSE(IsBufferLayoutWithinSize(
        { GRAPHIC_PIXEL_FMT_YCBCR_422_SP, width, height, rgbaStride, rgbaSize }, rgbaSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_RGB_888, width, height, rgbaStride, rgbaSize },
        rgbaSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_Y8, width, height, rgbaStride, rgbaSize }, rgbaSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ nv12, width, height, rgbaStride, rgbaSize }, rgbaSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ nv12, width, oddHeight, width, nv12OddSize - 1 }, nv12OddSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize(
        { GRAPHIC_PIXEL_FMT_YCBCR_P010, width, height, width, p010Size }, p010Size));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_BLOB, width, 1, width, width }, width));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_VENDER_PRIVATE1, width, height, width, rgbaSize },
        rgbaSize));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_BUTT, width, height, rgbaStride, rgbaSize }, rgbaSize));

    constexpr int32_t oddWidth = 1023;
    ASSERT_TRUE(IsBufferLayoutWithinSize({ nv12, oddWidth, height, width, nv12Size }, nv12Size));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ nv12, oddWidth, height, oddWidth, nv12Size }, nv12Size));
    ASSERT_TRUE(IsBufferLayoutWithinSize(
        { GRAPHIC_PIXEL_FMT_YCBCR_P010, oddWidth, height, p010Stride, p010Size }, p010Size));
    ASSERT_FALSE(IsBufferLayoutWithinSize(
        { GRAPHIC_PIXEL_FMT_YCBCR_P010, oddWidth, height, oddWidth * 2, p010Size }, p010Size));
}

/*
* Function: IsBufferLayoutWithinSize
* Type: Function
* Rank: Important(2)
* EnvConditions: N/A
* CaseDescription:
    1. reject FP16 and RGBA_1010108, which this module cannot convert, even when a generous layout would fit
 */
HWTEST_F(PixelMapFromSurfaceTest, IsBufferLayoutWithinSize003, Function | MediumTest| Level3)
{
    constexpr int32_t width = 1024;
    constexpr int32_t height = 1024;
    constexpr int32_t stride = width * 8;
    constexpr int32_t size = stride * height;

    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_FP16, width, height, stride, size }, size));
    ASSERT_FALSE(IsBufferLayoutWithinSize({ GRAPHIC_PIXEL_FMT_RGBA_1010108, width, height, stride, size }, size));
}

/*
* Function: SurfaceBufferIntegrity
* Type: Function
* Rank: Important(2)
* EnvConditions: DMA SurfaceBuffer allocation is available
* CaseDescription:
    1. a freshly allocated SurfaceBuffer passes both the field check and the allocation size check
    2. after raising height and size past the real allocation through the raw BufferHandle, both checks fail
 */
HWTEST_F(PixelMapFromSurfaceTest, SurfaceBufferIntegrity001, Function | MediumTest| Level3)
{
    constexpr int32_t bufferSide = 100;
    BufferRequestConfig requestConfig = {
        .width = bufferSide,
        .height = bufferSide,
        .strideAlignment = 0x8,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
    };
    sptr<SurfaceBuffer> buffer = SurfaceBuffer::Create();
    ASSERT_NE(buffer, nullptr);
    ASSERT_EQ(buffer->Alloc(requestConfig), GSERROR_OK);
    BufferHandle* handle = buffer->GetBufferHandle();
    ASSERT_NE(handle, nullptr);
    auto layoutOf = [](const BufferHandle* h) {
        return BufferLayoutInfo { h->format, h->width, h->height, h->stride, h->size };
    };
    const int64_t allocationSize = GetFdAllocationSize(handle->fd);
    ASSERT_GT(allocationSize, 0);
    ASSERT_TRUE(buffer->CheckBufferHandleFields());
    ASSERT_TRUE(IsBufferLayoutWithinSize(layoutOf(handle), allocationSize));

    // One row more than the real allocation holds, whatever size the dma-buf heap rounded it up to.
    const int64_t forgedHeight = allocationSize / handle->stride + 1;
    ASSERT_LE(forgedHeight * handle->stride, static_cast<int64_t>(std::numeric_limits<int32_t>::max()));
    const int32_t originalHeight = handle->height;
    const int32_t originalSize = handle->size;
    handle->height = static_cast<int32_t>(forgedHeight);
    handle->size = handle->height * handle->stride;
    EXPECT_FALSE(buffer->CheckBufferHandleFields());
    EXPECT_FALSE(IsBufferLayoutWithinSize(layoutOf(handle), allocationSize));
    handle->height = originalHeight;
    handle->size = originalSize;
}
} // namespace
} // namespace Rosen
} // namespace OHOS
