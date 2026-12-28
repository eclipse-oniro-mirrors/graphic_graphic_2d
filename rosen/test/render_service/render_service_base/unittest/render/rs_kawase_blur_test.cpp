/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, Hardware
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "gtest/gtest.h"

#include <cmath>
#include <limits>
#include <thread>

#include "platform/common/rs_system_properties.h"
#include "render/rs_kawase_blur.h"
#include "skia_adapter/skia_image.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace Rosen {
namespace {
class DimensionSkiaImage : public Drawing::SkiaImage {
public:
    DimensionSkiaImage(int width, int height) : width_(width), height_(height) {}

    int GetWidth() const override
    {
        return width_;
    }

    int GetHeight() const override
    {
        return height_;
    }

private:
    int width_;
    int height_;
};

std::shared_ptr<Drawing::Image> CreateDimensionImage(int width, int height)
{
    auto image = std::make_shared<Drawing::Image>();
    image->imageImplPtr = std::make_shared<DimensionSkiaImage>(width, height);
    return image;
}
} // namespace

class KawaseBlurFilterTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void KawaseBlurFilterTest::SetUpTestCase() {}
void KawaseBlurFilterTest::TearDownTestCase() {}
void KawaseBlurFilterTest::SetUp() {}
void KawaseBlurFilterTest::TearDown() {}

/**
 * @tc.name: testInterface
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, testInterface, TestSize.Level1)
{
    KawaseBlurFilter* kawaseBlurFilter = KawaseBlurFilter::GetKawaseBlurFilter();

    Drawing::Canvas canvas;
    Drawing::Rect src;
    Drawing::Rect dst;
    KawaseParameter param = KawaseParameter(src, dst, 1);
    std::shared_ptr<Drawing::Image> image;

    EXPECT_FALSE(kawaseBlurFilter->ApplyKawaseBlur(canvas, image, param));
}

/**
* @tc.name: ThreadLocalKawaseBlurFilter
* @tc.desc: Verify the filter is reused in one thread and isolated between threads
* @tc.type: FUNC
*/
HWTEST_F(KawaseBlurFilterTest, ThreadLocalKawaseBlurFilter, TestSize.Level1)
{
    auto currentFilter = KawaseBlurFilter::GetKawaseBlurFilter();
    EXPECT_EQ(currentFilter, KawaseBlurFilter::GetKawaseBlurFilter());

    KawaseBlurFilter* otherThreadFilter = nullptr;
    std::thread worker([&otherThreadFilter]() {
        otherThreadFilter = KawaseBlurFilter::GetKawaseBlurFilter();
    });
    worker.join();

    EXPECT_NE(currentFilter, otherThreadFilter);
}

/**
 * @tc.name: setupBlurEffectAdvancedFilterTest001
 * @tc.desc: Verify function setupBlurEffectAdvancedFilter
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, setupBlurEffectAdvancedFilterTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    kawaseBlurFilter->setupBlurEffectAdvancedFilter();
    EXPECT_NE(kawaseBlurFilter->blurEffectAF_, nullptr);
}

/**
 * @tc.name: GetShaderTransformTest001
 * @tc.desc: Verify function GetShaderTransform
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, GetShaderTransformTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas(1, 1);
    Drawing::Rect blurRect;
    kawaseBlurFilter->GetShaderTransform(&canvas, blurRect, 1.0f, 1.0f);
    EXPECT_NE(kawaseBlurFilter, nullptr);
}

/**
 * @tc.name: OutputOriginalImageTest001
 * @tc.desc: Verify function OutputOriginalImage
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, OutputOriginalImageTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas(1, 1);
    auto image = std::make_shared<Drawing::Image>();
    Drawing::Rect srcRect;
    Drawing::Rect dstRect;
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter param(srcRect, dstRect, 1, colorFilter, 0.f);
    kawaseBlurFilter->OutputOriginalImage(canvas, image, param);
    EXPECT_NE(kawaseBlurFilter, nullptr);
}

/**
* @tc.name: OutputOriginalImageDimensionGuard
* @tc.desc: Verify zero width, zero height and valid image dimensions
* @tc.type: FUNC
*/
HWTEST_F(KawaseBlurFilterTest, OutputOriginalImageDimensionGuard, TestSize.Level1)
{
    KawaseBlurFilter filter;
    Drawing::Canvas canvas(1, 1);
    Drawing::Rect rect(0.f, 0.f, 1.f, 1.f);
    KawaseParameter param(rect, rect, 1);

    filter.OutputOriginalImage(canvas, CreateDimensionImage(0, 1), param);
    filter.OutputOriginalImage(canvas, CreateDimensionImage(1, 0), param);

    Drawing::Bitmap bitmap;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_OPAQUE };
    ASSERT_TRUE(bitmap.Build(1, 1, format));
    auto validImage = std::make_shared<Drawing::Image>();
    ASSERT_TRUE(validImage->BuildFromBitmap(bitmap));
    filter.OutputOriginalImage(canvas, validImage, param);
}

/**
 * @tc.name: ApplyBlurTest001
 * @tc.desc: Verify function ApplyBlur
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, ApplyBlurTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas(1, 1);
    auto image = std::make_shared<Drawing::Image>();
    auto blurImage = std::make_shared<Drawing::Image>();
    Drawing::Rect srcRect;
    Drawing::Rect dstRect;
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter param(srcRect, dstRect, 1, colorFilter, 0.f);
    EXPECT_TRUE(kawaseBlurFilter->ApplyBlur(canvas, image, blurImage, param));
}

/**
 * @tc.name: ApplyBlurTest002
 * @tc.desc: Verify function ApplyBlur
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, ApplyBlurTest002, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas(1, 1);
    auto blurImage = std::make_shared<Drawing::Image>();
    Drawing::Rect srcRect;
    Drawing::Rect dstRect;
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter param(srcRect, dstRect, 1, colorFilter, 0.f);
    EXPECT_TRUE(!kawaseBlurFilter->ApplyBlur(canvas, nullptr, blurImage, param));
}

/**
 * @tc.name: AdjustRadiusAndScaleTest001
 * @tc.desc: Verify function AdjustRadiusAndScale
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, AdjustRadiusAndScaleTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    kawaseBlurFilter->ComputeRadiusAndScale(101);
    EXPECT_EQ(kawaseBlurFilter->blurScale_, 0.0625f);
    kawaseBlurFilter->ComputeRadiusAndScale(40);
    EXPECT_EQ(kawaseBlurFilter->blurScale_, 0.125f);
    kawaseBlurFilter->ComputeRadiusAndScale(20);
    EXPECT_EQ(kawaseBlurFilter->blurScale_, 0.25f);
    kawaseBlurFilter->ComputeRadiusAndScale(1);
    EXPECT_EQ(kawaseBlurFilter->blurScale_, 0.5F);
}

/**
 * @tc.name: GetDescriptionTest001
 * @tc.desc: Verify function GetDescription
 * @tc.type:FUNC
 */
HWTEST_F(KawaseBlurFilterTest, GetDescriptionTest001, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    EXPECT_EQ(kawaseBlurFilter->GetDescription(), "blur radius is 0.000000");
}

/**
 * @tc.name: CheckInputImageTest
 * @tc.desc: Verify function CheckInputImage
 * @tc.type:FUNC
 * @tc.require: issueI9TOXM
 */
HWTEST_F(KawaseBlurFilterTest, CheckInputImageTest, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas(1, 1);
    auto image = std::make_shared<Drawing::Image>();
    auto checkedImage = std::make_shared<Drawing::Image>();
    Drawing::Rect srcRect;
    Drawing::Rect dstRect;
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter param(srcRect, dstRect, 1, colorFilter, 0.f);
    kawaseBlurFilter->CheckInputImage(canvas, image, param, checkedImage);
    EXPECT_EQ(param.src.GetBottom(), 0);
}

/**
 * @tc.name: ExecutePingPongBlurTest
 * @tc.desc: Verify function ExecutePingPongBlur
 * @tc.type: FUNC
 * @tc.require: issuesI9PH4G
 */
HWTEST_F(KawaseBlurFilterTest, ExecutePingPongBlurTest, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    Drawing::Canvas canvas;
    auto input = std::make_shared<Drawing::Image>();
    Drawing::Rect srcRect;
    Drawing::Rect dstRect;
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter inParam(srcRect, dstRect, 1, colorFilter, 0.f);
    KawaseBlurFilter::BlurParams blur;
    kawaseBlurFilter->ExecutePingPongBlur(canvas, input, inParam, blur);
    kawaseBlurFilter->SetupSimpleFilter();
    kawaseBlurFilter->ExecutePingPongBlur(canvas, input, inParam, blur);
    EXPECT_EQ(kawaseBlurFilter->blurEffectAF_, nullptr);
}

/**
 * @tc.name: ComputeRadiusAndScaleBoundaryTest
 * @tc.desc: Verify ComputeRadiusAndScale clamps negative radius to 0 and avoids overflow with extreme radius
 * @tc.type: FUNC
 */
HWTEST_F(KawaseBlurFilterTest, ComputeRadiusAndScaleBoundaryTest, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();

    // negative radius clamps to 0
    kawaseBlurFilter->ComputeRadiusAndScale(-100);
    EXPECT_EQ(kawaseBlurFilter->blurRadius_, 0.0f);

    // extreme radius avoids int overflow; float multiplication yields finite value selecting scaleFactor3
    constexpr int extremeRadius = std::numeric_limits<int>::max();
    kawaseBlurFilter->ComputeRadiusAndScale(extremeRadius);
    EXPECT_TRUE(std::isfinite(kawaseBlurFilter->blurRadius_));
    EXPECT_GT(kawaseBlurFilter->blurRadius_, 400.f); // exceeds radiusStep3
    EXPECT_FLOAT_EQ(kawaseBlurFilter->blurScale_, 0.0625f); // 0.0625 : scaleFactor3
}

/**
 * @tc.name: ExecutePingPongBlurSimpleShaderNullTest
 * @tc.desc: Verify ExecutePingPongBlur returns nullptr when ApplySimpleFilter fails (no GPU context)
 * @tc.type: FUNC
 */
HWTEST_F(KawaseBlurFilterTest, ExecutePingPongBlurSimpleShaderNullTest, TestSize.Level1)
{
    auto kawaseBlurFilter = std::make_shared<KawaseBlurFilter>();
    kawaseBlurFilter->SetupSimpleFilter();
    ASSERT_NE(kawaseBlurFilter->simpleFilter_, nullptr);

    Drawing::Canvas canvas;
    auto input = CreateDimensionImage(100, 100);
    Drawing::Rect srcRect(0, 0, 100, 100);
    Drawing::Rect dstRect(0, 0, 100, 100);
    auto colorFilter = std::make_shared<Drawing::ColorFilter>();
    KawaseParameter inParam(srcRect, dstRect, 1, colorFilter, 0.f);
    KawaseBlurFilter::BlurParams blur;
    blur.numberOfPasses = 2;
    blur.width = 100;
    blur.height = 100;
    blur.radiusByPass = 1.0f;

    auto result = kawaseBlurFilter->ExecutePingPongBlur(canvas, input, inParam, blur);
    if (RSSystemProperties::GetBlurExtraFilterEnabled()) {
        EXPECT_EQ(result, nullptr);
    }
}

} // namespace Rosen
} // namespace OHOS
