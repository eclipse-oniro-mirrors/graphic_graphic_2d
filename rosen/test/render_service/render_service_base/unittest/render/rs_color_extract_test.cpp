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

#include <cmath>
#include <limits>

#include "gtest/gtest.h"
#include "include/render/rs_color_extract.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSColorExtractTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    std::shared_ptr<Drawing::Pixmap> pixmap = nullptr;
    std::shared_ptr<RSColorExtract> extract;
};

void RSColorExtractTest::SetUpTestCase() {}
void RSColorExtractTest::TearDownTestCase() {}
void RSColorExtractTest::SetUp()
{
    extract = std::make_shared<RSColorExtract>(pixmap);
}
void RSColorExtractTest::TearDown()
{
    extract.reset();
}

/**
 * @tc.name: testInterface
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(RSColorExtractTest, testInterface, TestSize.Level1)
{
    Drawing::ImageInfo imageInfo(1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    auto pixelmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    auto colorExtract = std::make_shared<RSColorExtract>(pixelmap);
    ASSERT_EQ(colorExtract->pixelmap_, pixelmap);

    double coordinates[4] = {1.f, 1.f, 1.f, 1.f};
    auto ohterColorExtract = std::make_shared<RSColorExtract>(pixelmap, coordinates);
    ASSERT_EQ(ohterColorExtract->pixelmap_, pixelmap);

    auto nullColorExtract1 = std::make_shared<RSColorExtract>(nullptr);
    auto nullColorExtract2 = std::make_shared<RSColorExtract>(nullptr, nullptr);
    ASSERT_EQ(nullColorExtract1->pixelmap_, nullptr);
    ASSERT_EQ(nullColorExtract2->pixelmap_, nullptr);
}

/**
 * @tc.name: QuantizedRedTest
 * @tc.desc: Verify function QuantizedRed
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, QuantizedRedTest, TestSize.Level1)
{
    auto pixmapTest = std::make_shared<Drawing::Pixmap>();
    auto extractTest = std::make_shared<RSColorExtract>(pixmapTest);
    EXPECT_EQ(extractTest->QuantizedRed(0), 0);
}

/**
 * @tc.name: QuantizedGreenTest
 * @tc.desc: Verify function QuantizedGreen
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, QuantizedGreenTest, TestSize.Level1)
{
    EXPECT_EQ(extract->QuantizedGreen(0), 0);
}

/**
 * @tc.name: QuantizedBlueTest
 * @tc.desc: Verify function QuantizedBlue
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, QuantizedBlueTest, TestSize.Level1)
{
    EXPECT_EQ(extract->QuantizedBlue(0), 0);
}

/**
 * @tc.name: ModifyWordWidthTest
 * @tc.desc: Verify function ModifyWordWidth
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, ModifyWordWidthTest, TestSize.Level1)
{
    EXPECT_EQ(extract->ModifyWordWidth(0, 0, 1), 0);
    EXPECT_EQ(extract->ModifyWordWidth(0, 1, 0), 0);
}

/**
 * @tc.name: GetARGB32ColorRTest
 * @tc.desc: Verify function GetARGB32ColorR
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, GetARGB32ColorRTest, TestSize.Level1)
{
    EXPECT_EQ(extract->GetARGB32ColorR(0), 0);
}

/**
 * @tc.name: GetARGB32ColorGTest
 * @tc.desc: Verify function GetARGB32ColorG
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, GetARGB32ColorGTest, TestSize.Level1)
{
    EXPECT_EQ(extract->GetARGB32ColorG(0), 0);
}

/**
 * @tc.name: GetARGB32ColorBTest
 * @tc.desc: Verify function GetARGB32ColorB
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, GetARGB32ColorBTest, TestSize.Level1)
{
    EXPECT_EQ(extract->GetARGB32ColorB(0), 0);
}

/**
 * @tc.name: QuantizeFromRGB888Test
 * @tc.desc: Verify function QuantizeFromRGB888
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, QuantizeFromRGB888Test, TestSize.Level1)
{
    EXPECT_EQ(extract->QuantizeFromRGB888(0), 0);
}

/**
 * @tc.name: ApproximateToRGB888Test
 * @tc.desc: Verify function ApproximateToRGB888
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, ApproximateToRGB888Test, TestSize.Level1)
{
    EXPECT_EQ(extract->ApproximateToRGB888(0, 0, 0), 0);
}

/**
 * @tc.name: ApproximateToRGB888Test002
 * @tc.desc: Verify function ApproximateToRGB888
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, ApproximateToRGB888Test002, TestSize.Level1)
{
    EXPECT_EQ(extract->ApproximateToRGB888(0), 0);
}

/**
 * @tc.name: QuantizePixelsTest
 * @tc.desc: Verify function QuantizePixels
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, QuantizePixelsTest, TestSize.Level1)
{
    EXPECT_FALSE(extract->QuantizePixels(0).empty());
}

/**
 * @tc.name: SplitBoxesTest
 * @tc.desc: Verify function SplitBoxes
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, SplitBoxesTest, TestSize.Level1)
{
    std::priority_queue<RSColorExtract::VBox, std::vector<RSColorExtract::VBox>, std::less<RSColorExtract::VBox>>
        colorVBoxPriorityQueue;
    RSColorExtract colorExtract(pixmap);
    RSColorExtract::VBox colorExtractionBox(1, 0, &colorExtract);
    colorVBoxPriorityQueue.push(colorExtractionBox);
    colorExtract.SplitBoxes(colorVBoxPriorityQueue, 0);
    EXPECT_FALSE(colorVBoxPriorityQueue.empty());
    extract->SplitBoxes(colorVBoxPriorityQueue, 2);
    EXPECT_TRUE(colorVBoxPriorityQueue.empty());
}

/**
 * @tc.name: cmpTest
 * @tc.desc: Verify function cmp
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, cmpTest, TestSize.Level1)
{
    // for test
    std::pair<uint32_t, uint32_t> firstPair(1, 2);
    std::pair<uint32_t, uint32_t> secondPair(2, 1);
    EXPECT_TRUE(extract->cmp(firstPair, secondPair));
}

/**
 * @tc.name: GenerateAverageColorsTest
 * @tc.desc: Verify function GenerateAverageColors
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, GenerateAverageColorsTest, TestSize.Level1)
{
    std::priority_queue<RSColorExtract::VBox, std::vector<RSColorExtract::VBox>, std::less<RSColorExtract::VBox>>
        colorVBoxPriorityQueue;
    EXPECT_TRUE(extract->GenerateAverageColors(colorVBoxPriorityQueue).empty());
    RSColorExtract colorExtract(pixmap);
    RSColorExtract::VBox colorExtractionBox(1, 0, &colorExtract);
    colorVBoxPriorityQueue.push(colorExtractionBox);
    EXPECT_FALSE(extract->GenerateAverageColors(colorVBoxPriorityQueue).empty());
}

/**
 * @tc.name: SetFeatureColorNumTest
 * @tc.desc: Verify function SetFeatureColorNum
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, SetFeatureColorNumTest, TestSize.Level1)
{
    extract->SetFeatureColorNum(0);
    EXPECT_EQ(extract->specifiedFeatureColorNum_, 0);
}

/**
 * @tc.name: Rgb2GrayTest
 * @tc.desc: Verify function Rgb2Gray
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, Rgb2GrayTest, TestSize.Level1)
{
    EXPECT_EQ(extract->Rgb2Gray(0), 0);
}

/**
 * @tc.name: CalcGrayMsdTest
 * @tc.desc: Verify function CalcGrayMsd
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, CalcGrayMsdTest, TestSize.Level1)
{
    EXPECT_EQ(extract->CalcGrayMsd(), 0);
    Drawing::ImageInfo imageInfo(
        1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN, Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    pixmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    auto extract2 = std::make_shared<RSColorExtract>(pixmap);
    EXPECT_EQ(extract2->CalcGrayMsd(), 0);
}

/**
 * @tc.name: NormalizeRgbTest
 * @tc.desc: Verify function NormalizeRgb
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, NormalizeRgbTest, TestSize.Level1)
{
    // for test
    float expectedNormalizedRgbFor255 = pow((1.0 + 0.055) / 1.055, 2.4);
    EXPECT_EQ(extract->NormalizeRgb(0), 0.f);
    EXPECT_EQ(extract->NormalizeRgb(255), expectedNormalizedRgbFor255);
}

/**
 * @tc.name: CalcRelativeLumTest
 * @tc.desc: Verify function CalcRelativeLum
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, CalcRelativeLumTest, TestSize.Level1)
{
    EXPECT_EQ(extract->CalcRelativeLum(0), 0.f);
}

/**
 * @tc.name: CalcContrastToWhiteTest
 * @tc.desc: Verify function CalcContrastToWhite
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, CalcContrastToWhiteTest, TestSize.Level1)
{
    EXPECT_EQ(extract->CalcContrastToWhite(), 0.f);
    Drawing::ImageInfo imageInfo(
        1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN, Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    pixmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    auto extract2 = std::make_shared<RSColorExtract>(pixmap);
    EXPECT_NE(extract2->CalcContrastToWhite(), 0.f);
}

/**
 * @tc.name: GetNFeatureColorsTest
 * @tc.desc: Verify function GetNFeatureColors
 * @tc.type:FUNC
 * @tc.require: issueI9I9D1
 */
HWTEST_F(RSColorExtractTest, GetNFeatureColorsTest, TestSize.Level1)
{
    extract->GetNFeatureColors(0);
    EXPECT_EQ(extract->colorValLen_, 0);
    Drawing::ImageInfo imageInfo(
        1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN, Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    pixmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    auto extract2 = std::make_shared<RSColorExtract>(pixmap);
    extract2->GetNFeatureColors(0);
    extract2->GetNFeatureColors(1);
    EXPECT_NE(extract2->colorValLen_, 0);
}

/**
 * @tc.name: RSColorExtractWithCoordinatesZeroDimension
 * @tc.desc: Verify constructor returns early when pixmap width or height is <= 0
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithCoordinatesZeroDimension, TestSize.Level1)
{
    Drawing::ImageInfo zeroWidthInfo(0, 10, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 0;
    size_t rowBytes = 1;
    auto zeroWidthPixmap = std::make_shared<Drawing::Pixmap>(zeroWidthInfo, &addr, rowBytes);
    double coords[4] = {0.0, 0.0, 1.0, 1.0};
    auto zeroWidthExtract = std::make_shared<RSColorExtract>(zeroWidthPixmap, coords);
    EXPECT_EQ(zeroWidthExtract->pixelmap_, zeroWidthPixmap);
    EXPECT_EQ(zeroWidthExtract->colorVal_, nullptr);

    Drawing::ImageInfo zeroHeightInfo(10, 0, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    auto zeroHeightPixmap = std::make_shared<Drawing::Pixmap>(zeroHeightInfo, &addr, rowBytes);
    auto zeroHeightExtract = std::make_shared<RSColorExtract>(zeroHeightPixmap, coords);
    EXPECT_EQ(zeroHeightExtract->colorVal_, nullptr);
}

/**
 * @tc.name: RSColorExtractWithCoordinatesOverflow
 * @tc.desc: Verify constructor returns early when regionWidth * regionHeight overflows uint32_t
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithCoordinatesOverflow, TestSize.Level1)
{
    Drawing::ImageInfo bigInfo(65536, 65536, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 0;
    size_t rowBytes = 1;
    auto bigPixmap = std::make_shared<Drawing::Pixmap>(bigInfo, &addr, rowBytes);
    double coords[4] = {0.0, 0.0, 1.0, 1.0};
    auto overflowExtract = std::make_shared<RSColorExtract>(bigPixmap, coords);
    EXPECT_EQ(overflowExtract->pixelmap_, bigPixmap);
    EXPECT_EQ(overflowExtract->colorVal_, nullptr);
}

/**
 * @tc.name: RSColorExtractWithNonFiniteCoordinates
 * @tc.desc: Verify constructor normalizes NaN to 0.0, +Inf to 1.0, -Inf to 0.0 and still constructs
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithNonFiniteCoordinates, TestSize.Level1)
{
    Drawing::ImageInfo imageInfo(1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    auto pixelmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);

    double nanCoords[4] = {std::nan(""), std::nan(""), 1.0, 1.0};
    auto nanExtract = std::make_shared<RSColorExtract>(pixelmap, nanCoords);
    EXPECT_EQ(nanExtract->pixelmap_, pixelmap);
    EXPECT_NE(nanExtract->colorVal_, nullptr);

    double posInfCoords[4] = {0.0, 0.0, std::numeric_limits<double>::infinity(), 1.0};
    auto posInfExtract = std::make_shared<RSColorExtract>(pixelmap, posInfCoords);
    EXPECT_EQ(posInfExtract->pixelmap_, pixelmap);
    EXPECT_NE(posInfExtract->colorVal_, nullptr);

    double negInfCoords[4] = {std::numeric_limits<double>::infinity() * -1, 0.0, 1.0, 1.0};
    auto negInfExtract = std::make_shared<RSColorExtract>(pixelmap, negInfCoords);
    EXPECT_EQ(negInfExtract->pixelmap_, pixelmap);
    EXPECT_NE(negInfExtract->colorVal_, nullptr);
}

/**
 * @tc.name: RSColorExtractWithNullCoordinates
 * @tc.desc: Verify constructor returns early when coordinates is null but pixmap is valid
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithNullCoordinates, TestSize.Level1)
{
    Drawing::ImageInfo imageInfo(1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    auto pixelmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    auto extract = std::make_shared<RSColorExtract>(pixelmap, nullptr);
    EXPECT_EQ(extract->pixelmap_, pixelmap);
    EXPECT_EQ(extract->colorVal_, nullptr);
}

/**
 * @tc.name: RSColorExtractWithNegativeFiniteCoordinates
 * @tc.desc: Verify constructor clamps negative finite coordinates to 0.0 and still constructs
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithNegativeFiniteCoordinates, TestSize.Level1)
{
    Drawing::ImageInfo imageInfo(1, 1, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 1;
    size_t rowBytes = 1;
    auto pixelmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    double coords[4] = {-0.5, -0.5, 1.0, 1.0};
    auto extract = std::make_shared<RSColorExtract>(pixelmap, coords);
    EXPECT_EQ(extract->pixelmap_, pixelmap);
    EXPECT_NE(extract->colorVal_, nullptr);
}

/**
 * @tc.name: RSColorExtractWithTopGeBottom
 * @tc.desc: Verify constructor returns early when top >= bottom but left < right
 * @tc.type: FUNC
 */
HWTEST_F(RSColorExtractTest, RSColorExtractWithTopGeBottom, TestSize.Level1)
{
    constexpr int32_t width = 4;
    constexpr int32_t height = 4;
    Drawing::ImageInfo imageInfo(width, height, Drawing::ColorType::COLORTYPE_UNKNOWN,
        Drawing::AlphaType::ALPHATYPE_UNKNOWN, nullptr);
    int addr = 0;
    size_t rowBytes = 1;
    auto pixelmap = std::make_shared<Drawing::Pixmap>(imageInfo, &addr, rowBytes);
    double coords[4] = {0.0, 0.8, 1.0, 0.2};
    auto extract = std::make_shared<RSColorExtract>(pixelmap, coords);
    EXPECT_EQ(extract->pixelmap_, pixelmap);
    EXPECT_EQ(extract->colorVal_, nullptr);
}

} // namespace OHOS::Rosen