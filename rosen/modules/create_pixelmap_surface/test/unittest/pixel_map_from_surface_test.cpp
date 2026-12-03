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
} // namespace
} // namespace Rosen
} // namespace OHOS
