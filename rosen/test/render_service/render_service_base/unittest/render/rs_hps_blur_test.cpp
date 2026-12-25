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
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "utils/rect.h"
#include "draw/color.h"
#include "image/bitmap.h"
#include "render/rs_hps_blur.h"
#include "pipeline/rs_paint_filter_canvas.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class RSHpsBlurTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    std::shared_ptr<Drawing::Image> MakeImage(Drawing::Canvas& canvas);

    static inline Drawing::Canvas canvas_;
    std::shared_ptr<Drawing::Image> image_ { nullptr };

    // 1.0f, 1.0f, 2.0f, 2.0f is left top right bottom
    Drawing::Rect src_ { 1.0f, 1.0f, 2.0f, 2.0f };
    Drawing::Rect dst_ { 1.0f, 1.0f, 2.0f, 2.0f };
};

void RSHpsBlurTest::SetUpTestCase() {}
void RSHpsBlurTest::TearDownTestCase() {}
void RSHpsBlurTest::SetUp()
{
    canvas_.Restore();
    Drawing::Bitmap bmp;
    Drawing::BitmapFormat format { Drawing::COLORTYPE_RGBA_8888, Drawing::ALPHATYPE_PREMUL };
    bmp.Build(50, 50, format); // 50, 50  bitmap size
    bmp.ClearWithColor(Drawing::Color::COLOR_BLUE);
    image_ = bmp.MakeImage();
}

void RSHpsBlurTest::TearDown() {}

/**
 * @tc.name: GetShaderTransformTest
 * @tc.desc: Verify function GetShaderTransform
 * @tc.type:FUNC
 * @tc.require: issuesI9UWCD
 */
HWTEST_F(RSHpsBlurTest, GetShaderTransformTest, TestSize.Level1)
{
    Drawing::Matrix matrix;
    Drawing::Rect blurRect(0, 0, 100, 100);
    float scaleW = 1.0;
    float scaleH = 1.0;

    HpsBlurFilter filter;
    EXPECT_EQ(filter.GetShaderTransform(blurRect, scaleW, scaleH), matrix);
}

/**
 * @tc.name: GetMixEffectTest
 * @tc.desc: Verify function GetMixEffect
 * @tc.type:FUNC
 * @tc.require: issuesI9UWCD
 */
HWTEST_F(RSHpsBlurTest, GetMixEffectTest, TestSize.Level1)
{
    auto mixEffect = HpsBlurFilter::GetHpsBlurFilter().GetMixEffect();
    EXPECT_NE(mixEffect, nullptr);
}

/**
 * @tc.name: GetMixEffectConcurrentTest
 * @tc.desc: Verify concurrent GetMixEffect calls return the same cached effect
 * @tc.type:FUNC
 */
HWTEST_F(RSHpsBlurTest, GetMixEffectConcurrentTest, TestSize.Level1)
{
    constexpr int threadCount = 8;
    std::vector<std::shared_ptr<Drawing::RuntimeEffect>> effects(threadCount, nullptr);
    std::vector<std::thread> workers;
    workers.reserve(threadCount);
    for (int i = 0; i < threadCount; i++) {
        workers.emplace_back([&effects, i]() { effects[i] = HpsBlurFilter::GetHpsBlurFilter().GetMixEffect(); });
    }
    for (auto& worker : workers) {
        worker.join();
    }
    const auto cached = HpsBlurFilter::GetHpsBlurFilter().GetMixEffect();
    ASSERT_NE(cached, nullptr);
    for (const auto& effect : effects) {
        EXPECT_EQ(effect, cached);
    }
}

/**
 * @tc.name: SetShaderEffectTest
 * @tc.desc: Verify function SetShaderEffect
 * @tc.type:FUNC
 * @tc.require: issuesI9UWCD
 */
HWTEST_F(RSHpsBlurTest, SetShaderEffectTest, TestSize.Level1)
{
    Drawing::Brush brush;

    Drawing::SamplingOptions linear(Drawing::FilterMode::LINEAR, Drawing::MipmapMode::NONE);
    Drawing::Matrix blurMatrix;
    auto imageCache = std::make_shared<Drawing::Image>();
    const auto blurShader = Drawing::ShaderEffect::CreateImageShader(*imageCache, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, linear, blurMatrix);

    bool res = HpsBlurFilter::GetHpsBlurFilter().SetShaderEffect(brush, blurShader, imageCache);
    EXPECT_EQ(res, true);
}

/**
 * @tc.name: ApplyHpsBlurTest001
 * @tc.desc: Verify function ApplyHpsBlur
 * @tc.type:FUNC
 * @tc.require: issuesI9UWCD
 */
HWTEST_F(RSHpsBlurTest, ApplyHpsBlurTest001, TestSize.Level1)
{
    Drawing::Canvas canvas;
    auto image = std::make_shared<Drawing::Image>();
    float radius = 10;
    float saturationForHPS = 1.1;
    float brightnessForHPS = 1.0;
    auto param = Drawing::HpsBlurParameter(src_, dst_, radius, saturationForHPS, brightnessForHPS);
    float alpha = 0.8;
    Drawing::Brush brush;
    auto colorFilter = brush.GetFilter().GetColorFilter();

    HpsBlurFilter filter;
    EXPECT_EQ(filter.ApplyHpsBlur(canvas_, image, param, alpha, colorFilter), false);

    int16_t red = 10;
    int16_t green = 11;
    int16_t blue = 12;
    int16_t alpha1 = 13;
    RSColor maskColor(red, green, blue, alpha1);
    EXPECT_EQ(filter.ApplyHpsBlur(canvas_, image, param, alpha1, colorFilter, maskColor), false);
    EXPECT_EQ(filter.ApplyHpsBlur(canvas_, image, param, 0.0, colorFilter, maskColor), false);
}

/**
 * @tc.name: ApplyHpsBlurTest002
 * @tc.desc: Verify function ApplyHpsBlur
 * @tc.type:FUNC
 */
HWTEST_F(RSHpsBlurTest, ApplyHpsBlurTest002, TestSize.Level1)
{
    auto canvas = std::make_unique<Drawing::Canvas>();
    RSPaintFilterCanvas paintFilterCanvas(canvas.get());

    auto image = std::make_shared<Drawing::Image>();
    float radius = 10;
    float saturationForHPS = 1.1;
    float brightnessForHPS = 1.0;
    auto param = Drawing::HpsBlurParameter(src_, dst_, radius, saturationForHPS, brightnessForHPS);
    float alpha = 0.8;
    Drawing::Brush brush;
    auto colorFilter = brush.GetFilter().GetColorFilter();

    HpsBlurFilter filter;
    EXPECT_EQ(filter.ApplyHpsBlur(*canvas, image, param, alpha, colorFilter), false);

    int16_t red = 10;
    int16_t green = 11;
    int16_t blue = 12;
    int16_t alpha1 = 13;
    RSColor maskColor(red, green, blue, alpha1);
    EXPECT_EQ(filter.ApplyHpsBlur(*canvas, image, param, alpha1, colorFilter, maskColor), false);
    EXPECT_EQ(filter.ApplyHpsBlur(*canvas, image, param, 0.0, colorFilter, maskColor), false);
}

/**
 * @tc.name: ApplymaskColorFilterTest001
 * @tc.desc: Verify function ApplymaskColorFilter
 * @tc.type:FUNC
 */
HWTEST_F(RSHpsBlurTest, ApplymaskColorFilterTest001, TestSize.Level1)
{
    Drawing::Canvas canvas;
    HpsBlurFilter filter;
    float alpha1 = 0.0f;
    RSColor maskColor1 = RSColor();
    float newAlpha1 = filter.ApplyMaskColorFilter(canvas, alpha1, maskColor1);
    EXPECT_EQ(alpha1, newAlpha1);

    float alpha2 = 0.0f;
    RSColor maskColor2 = RSColor(255, 0, 0, 255); // maskColor1 r 255, g 0, b 0, a 255
    float newAlpha2 = filter.ApplyMaskColorFilter(canvas, alpha2, maskColor2);
    EXPECT_NE(alpha2, newAlpha2);

    float alpha3 = 0.0f;
    RSColor maskColor3 = RSColor(255, 255, 255, 0); // maskColor1 r 0, g 255, b 255, a 255
    float newAlpha3 = filter.ApplyMaskColorFilter(canvas, alpha3, maskColor3);
    EXPECT_EQ(alpha3, newAlpha3);

    float alpha4 = 0.5f;
    RSColor maskColor4 = RSColor(255, 255, 0, 255); // maskColor1 r 255, g 255, b 0, a 255
    float newAlpha4 = filter.ApplyMaskColorFilter(canvas, alpha4, maskColor4);
    EXPECT_NE(alpha4, newAlpha4);

    float alpha5 = 1.0f;
    RSColor maskColor5 = RSColor(255, 255, 255, 255); // maskColor1 r 255, g 255, b 255, a 255
    float newAlpha5 = filter.ApplyMaskColorFilter(canvas, alpha5, maskColor5);
    EXPECT_EQ(alpha5, newAlpha5);
}
} // namespace Rosen
} // namespace OHOS