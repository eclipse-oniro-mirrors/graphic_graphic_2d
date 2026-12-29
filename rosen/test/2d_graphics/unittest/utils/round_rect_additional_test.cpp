/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include <array>
#include <vector>

#include "gtest/gtest.h"

#include "utils/rect.h"
#include "utils/round_rect.h"
#include "utils/scalar.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace Drawing {
class RoundRectAdditionalTest : public testing::Test {};

HWTEST_F(RoundRectAdditionalTest, DefaultRoundRectHasZeroRadii, TestSize.Level1)
{
    RoundRect roundRect;

    EXPECT_TRUE(roundRect.IsSimpleRoundRect());
    EXPECT_EQ(roundRect.GetSimpleX(), 0.0f);
    EXPECT_EQ(roundRect.GetSimpleY(), 0.0f);
    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const Point& radius = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
        EXPECT_EQ(radius.GetX(), 0.0f);
        EXPECT_EQ(radius.GetY(), 0.0f);
    }
}

HWTEST_F(RoundRectAdditionalTest, SimpleConstructorAppliesRadiusToEveryCorner, TestSize.Level1)
{
    const Rect rect { 10.0f, 20.0f, 110.0f, 80.0f };
    RoundRect roundRect(rect, 8.0f, 12.0f);

    EXPECT_TRUE(roundRect.IsSimpleRoundRect());
    EXPECT_EQ(roundRect.GetRect(), rect);
    EXPECT_EQ(roundRect.GetSimpleX(), 8.0f);
    EXPECT_EQ(roundRect.GetSimpleY(), 12.0f);
    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const Point& radius = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
        EXPECT_EQ(radius.GetX(), 8.0f);
        EXPECT_EQ(radius.GetY(), 12.0f);
    }
}

HWTEST_F(RoundRectAdditionalTest, VectorConstructorPreservesProvidedCorners, TestSize.Level1)
{
    const Rect rect { 0.0f, 0.0f, 100.0f, 80.0f };
    const std::vector<Point> radii { { 4.0f, 6.0f }, { 8.0f, 10.0f } };
    RoundRect roundRect(rect, radii);

    EXPECT_FALSE(roundRect.IsSimpleRoundRect());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 4.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 6.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 8.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 10.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 0.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 0.0f);
}

HWTEST_F(RoundRectAdditionalTest, CopyConstructorRetainsRectRadiiAndSimpleFlag, TestSize.Level1)
{
    const Rect rect { 3.0f, 5.0f, 83.0f, 65.0f };
    RoundRect source(rect, 7.0f, 9.0f);
    RoundRect copy(source);

    EXPECT_TRUE(copy.IsSimpleRoundRect());
    EXPECT_EQ(copy.GetRect(), rect);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(), 7.0f);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 9.0f);

    source.SetCornerRadius(RoundRect::TOP_LEFT_POS, 1.0f, 2.0f);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 7.0f);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 9.0f);
}

HWTEST_F(RoundRectAdditionalTest, SettingOneCornerMakesRoundRectNonSimple, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 40.0f, 30.0f }, 3.0f, 4.0f);

    roundRect.SetCornerRadius(RoundRect::BOTTOM_RIGHT_POS, 5.0f, 6.0f);

    EXPECT_FALSE(roundRect.IsSimpleRoundRect());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 5.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(), 6.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 3.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 4.0f);
}

HWTEST_F(RoundRectAdditionalTest, OffsetMovesRectangleWithoutChangingCornerRadii, TestSize.Level1)
{
    RoundRect roundRect(Rect { 1.0f, 2.0f, 21.0f, 32.0f }, 2.0f, 3.0f);

    roundRect.Offset(-4.0f, 7.0f);

    EXPECT_EQ(roundRect.GetRect(), Rect(-3.0f, 9.0f, 17.0f, 39.0f));
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 2.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 3.0f);
}

HWTEST_F(RoundRectAdditionalTest, ClampToZeroReturnsTrueWhenAllCornersBecomeSquare, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 20.0f, 20.0f }, -1.0f, 4.0f);

    EXPECT_TRUE(roundRect.ClampToZero());
    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const Point& radius = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
        EXPECT_EQ(radius.GetX(), 0.0f);
        EXPECT_EQ(radius.GetY(), 0.0f);
    }
}

HWTEST_F(RoundRectAdditionalTest, ClampToZeroSquaresOnlyInvalidCorners, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 20.0f, 20.0f }, 1.0f, 1.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 0.0f, 5.0f);

    EXPECT_FALSE(roundRect.ClampToZero());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 0.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 0.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(), 1.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 1.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiLeavesFittingCornersUnchanged, TestSize.Level1)
{
    const std::vector<Point> radii { { 10.0f, 8.0f }, { 12.0f, 9.0f }, { 11.0f, 7.0f }, { 9.0f, 6.0f } };
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 80.0f }, radii);

    EXPECT_FALSE(roundRect.ScaleRadii());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 10.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 9.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 11.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiFitsHorizontalSumsToRectangleWidth, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 100.0f }, 60.0f, 10.0f);

    EXPECT_TRUE(roundRect.ScaleRadii());
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(),
        100.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiFitsVerticalSumsToRectangleHeight, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 80.0f, 60.0f }, 10.0f, 50.0f);

    EXPECT_TRUE(roundRect.ScaleRadii());
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(),
        60.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(),
        60.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiLeavesNonPositiveRectangleUnmodified, TestSize.Level1)
{
    const std::vector<Point> radii { { 12.0f, 14.0f }, { 16.0f, 18.0f } };
    RoundRect roundRect(Rect { 5.0f, 5.0f, 5.0f, 25.0f }, radii);

    EXPECT_FALSE(roundRect.ScaleRadii());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 12.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 14.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 16.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 18.0f);
}

HWTEST_F(RoundRectAdditionalTest, AdjustRadiiXKeepsPairWithinLimitAfterRounding, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 20.0f, 20.0f }, 0.0f, 0.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_LEFT_POS, 7.0f, 1.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 7.0f, 1.0f);

    roundRect.AdjustRadiiX(10.0, 1.0, RoundRect::TOP_LEFT_POS, RoundRect::TOP_RIGHT_POS);

    const float sum = roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                      roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX();
    EXPECT_LE(sum, 10.0f);
    EXPECT_NEAR(sum, 10.0f, 0.0001f);
}

HWTEST_F(RoundRectAdditionalTest, DumpIncludesRectangleAndAllCornerRadii, TestSize.Level1)
{
    const std::vector<Point> radii { { 1.0f, 2.0f }, { 3.0f, 4.0f }, { 5.0f, 6.0f }, { 7.0f, 8.0f } };
    RoundRect roundRect(Rect { 1.0f, 2.0f, 11.0f, 22.0f }, radii);
    std::string output;

    roundRect.Dump(output);

    EXPECT_FALSE(output.empty());
    EXPECT_NE(output.find("rect"), std::string::npos);
    EXPECT_NE(output.find("radiusXY"), std::string::npos);
    EXPECT_NE(output.find("7"), std::string::npos);
    EXPECT_NE(output.find("8"), std::string::npos);
}

HWTEST_F(RoundRectAdditionalTest, AdjustRadiiYKeepsPairWithinLimitAfterRounding, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 20.0f, 20.0f }, 0.0f, 0.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 1.0f, 7.0f);
    roundRect.SetCornerRadius(RoundRect::BOTTOM_RIGHT_POS, 1.0f, 7.0f);

    roundRect.AdjustRadiiY(10.0, 1.0, RoundRect::TOP_RIGHT_POS, RoundRect::BOTTOM_RIGHT_POS);

    const float sum = roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                      roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY();
    EXPECT_LE(sum, 10.0f);
    EXPECT_NEAR(sum, 10.0f, 0.0001f);
}

HWTEST_F(RoundRectAdditionalTest, SetRectDoesNotChangeCornerRadii, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 20.0f, 20.0f }, 8.0f, 6.0f);
    const Rect newRect { 10.0f, 15.0f, 30.0f, 35.0f };

    roundRect.SetRect(newRect);

    EXPECT_EQ(roundRect.GetRect(), newRect);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 8.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 6.0f);
}

HWTEST_F(RoundRectAdditionalTest, VectorConstructorScalesOversizedCornerSums, TestSize.Level1)
{
    const std::vector<Point> radii { { 80.0f, 50.0f }, { 80.0f, 50.0f }, { 80.0f, 50.0f }, { 80.0f, 50.0f } };
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 60.0f }, radii);

    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(),
        60.0f);
}

HWTEST_F(RoundRectAdditionalTest, SimpleFieldValiditySurvivesRadiusUpdates, TestSize.Level1)
{
    RoundRect roundRect;
    EXPECT_TRUE(roundRect.IsSimpleFieldByteValid());

    roundRect.SetCornerRadius(RoundRect::TOP_LEFT_POS, 1.0f, 2.0f);

    EXPECT_TRUE(roundRect.IsSimpleFieldByteValid());
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiDoesNotChangePairsAlreadyAtTheLimit, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 120.0f }, 50.0f, 20.0f);

    EXPECT_FALSE(roundRect.ScaleRadii());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 50.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 50.0f);
}

HWTEST_F(RoundRectAdditionalTest, ClampToZeroPreservesPositiveRadii, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 30.0f, 30.0f }, 2.0f, 3.0f);

    EXPECT_FALSE(roundRect.ClampToZero());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 2.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 3.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 2.0f);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(), 3.0f);
}

HWTEST_F(RoundRectAdditionalTest, ReplacingRectRetainsSimpleRoundRectClassification, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 10.0f, 10.0f }, 2.0f, 2.0f);
    roundRect.SetRect(Rect { 5.0f, 5.0f, 25.0f, 35.0f });

    EXPECT_TRUE(roundRect.IsSimpleRoundRect());
    EXPECT_EQ(roundRect.GetRect(), Rect(5.0f, 5.0f, 25.0f, 35.0f));
    EXPECT_EQ(roundRect.GetSimpleX(), 2.0f);
    EXPECT_EQ(roundRect.GetSimpleY(), 2.0f);
}

HWTEST_F(RoundRectAdditionalTest, AdjustRadiiXScalesBothCornersWithoutChangingYValues, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 100.0f }, 0.0f, 0.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_LEFT_POS, 8.0f, 3.0f);
    roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 4.0f, 5.0f);

    roundRect.AdjustRadiiX(100.0, 0.5, RoundRect::TOP_LEFT_POS, RoundRect::TOP_RIGHT_POS);

    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 4.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 2.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 3.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 5.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiUsesMostRestrictiveDimensionForAllCorners, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 60.0f }, 80.0f, 20.0f);

    EXPECT_TRUE(roundRect.ScaleRadii());
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 50.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 50.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 50.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(), 50.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 12.5f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 12.5f);
}

HWTEST_F(RoundRectAdditionalTest, EmptyCornerVectorProducesSquareCorners, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 40.0f, 30.0f }, {});

    EXPECT_FALSE(roundRect.IsSimpleRoundRect());
    EXPECT_FALSE(roundRect.ScaleRadii());
    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const Point& radius = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
        EXPECT_EQ(radius.GetX(), 0.0f);
        EXPECT_EQ(radius.GetY(), 0.0f);
    }
}

HWTEST_F(RoundRectAdditionalTest, CornerRadiiRemainIndependentAcrossAllPositions, TestSize.Level1)
{
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 80.0f }, 0.0f, 0.0f);
    const std::vector<Point> radii = { Point(1.0f, 2.0f), Point(3.0f, 4.0f), Point(5.0f, 6.0f), Point(7.0f, 8.0f) };

    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const auto position = static_cast<RoundRect::CornerPos>(corner);
        roundRect.SetCornerRadius(position, radii[corner].GetX(), radii[corner].GetY());
    }

    for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
        const Point& actual = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
        EXPECT_EQ(actual, radii[corner]);
    }
}

HWTEST_F(RoundRectAdditionalTest, CopyRetainsNonSimpleCornerConfiguration, TestSize.Level1)
{
    RoundRect source(Rect { 0.0f, 0.0f, 40.0f, 30.0f }, 4.0f, 5.0f);
    source.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 7.0f, 8.0f);
    RoundRect copy(source);

    EXPECT_FALSE(copy.IsSimpleRoundRect());
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 4.0f);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 7.0f);
    EXPECT_EQ(copy.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 8.0f);
    EXPECT_EQ(copy.GetRect(), source.GetRect());
}

HWTEST_F(RoundRectAdditionalTest, AdjustRadiiXMatrixAppliesScaleWithoutChangingVerticalComponents, TestSize.Level1)
{
    struct RadiusCase {
        float first;
        float second;
        double limit;
        double scale;
        float expectedFirst;
        float expectedSecond;
    };
    const std::array<RadiusCase, 8> cases { { { 8.0f, 4.0f, 20.0, 0.5, 4.0f, 2.0f },
        { 20.0f, 15.0f, 40.0, 0.25, 5.0f, 3.75f }, { 7.0f, 3.0f, 12.0, 1.0, 7.0f, 3.0f },
        { 0.0f, 9.0f, 20.0, 0.5, 0.0f, 4.5f }, { 5.0f, 5.0f, 20.0, 0.0, 0.0f, 0.0f },
        { 4.0f, 2.0f, 20.0, 0.75, 3.0f, 1.5f }, { 9.0f, 1.0f, 20.0, 0.25, 2.25f, 0.25f },
        { 2.0f, 6.0f, 20.0, 0.5, 1.0f, 3.0f } } };
    for (const auto& testCase : cases) {
        RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 100.0f }, 0.0f, 0.0f);
        roundRect.SetCornerRadius(RoundRect::TOP_LEFT_POS, testCase.first, 13.0f);
        roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, testCase.second, 17.0f);

        roundRect.AdjustRadiiX(testCase.limit, testCase.scale, RoundRect::TOP_LEFT_POS, RoundRect::TOP_RIGHT_POS);

        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), testCase.expectedFirst);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), testCase.expectedSecond);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 13.0f);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 17.0f);
        EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                      roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
            testCase.limit);
    }
}

HWTEST_F(RoundRectAdditionalTest, AdjustRadiiYMatrixAppliesScaleWithoutChangingHorizontalComponents, TestSize.Level1)
{
    struct RadiusCase {
        float first;
        float second;
        double limit;
        double scale;
        float expectedFirst;
        float expectedSecond;
    };
    const std::array<RadiusCase, 8> cases { { { 8.0f, 4.0f, 20.0, 0.5, 4.0f, 2.0f },
        { 20.0f, 15.0f, 40.0, 0.25, 5.0f, 3.75f }, { 7.0f, 3.0f, 12.0, 1.0, 7.0f, 3.0f },
        { 0.0f, 9.0f, 20.0, 0.5, 0.0f, 4.5f }, { 5.0f, 5.0f, 20.0, 0.0, 0.0f, 0.0f },
        { 4.0f, 2.0f, 20.0, 0.75, 3.0f, 1.5f }, { 9.0f, 1.0f, 20.0, 0.25, 2.25f, 0.25f },
        { 2.0f, 6.0f, 20.0, 0.5, 1.0f, 3.0f } } };
    for (const auto& testCase : cases) {
        RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 100.0f }, 0.0f, 0.0f);
        roundRect.SetCornerRadius(RoundRect::TOP_RIGHT_POS, 11.0f, testCase.first);
        roundRect.SetCornerRadius(RoundRect::BOTTOM_RIGHT_POS, 19.0f, testCase.second);

        roundRect.AdjustRadiiY(testCase.limit, testCase.scale, RoundRect::TOP_RIGHT_POS, RoundRect::BOTTOM_RIGHT_POS);

        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), testCase.expectedFirst);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(), testCase.expectedSecond);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 11.0f);
        EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 19.0f);
        EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                      roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(),
            testCase.limit);
    }
}

HWTEST_F(RoundRectAdditionalTest, ClampToZeroMatrixSquaresOnlyCornersWithNonPositiveAxes, TestSize.Level1)
{
    struct CornerCase {
        RoundRect::CornerPos corner;
        float x;
        float y;
    };
    const std::array<CornerCase, 8> cases { { { RoundRect::TOP_LEFT_POS, 0.0f, 4.0f },
        { RoundRect::TOP_LEFT_POS, 4.0f, 0.0f }, { RoundRect::TOP_RIGHT_POS, -1.0f, 4.0f },
        { RoundRect::TOP_RIGHT_POS, 4.0f, -1.0f }, { RoundRect::BOTTOM_RIGHT_POS, 0.0f, 0.0f },
        { RoundRect::BOTTOM_LEFT_POS, -3.0f, 6.0f }, { RoundRect::BOTTOM_LEFT_POS, 6.0f, -3.0f },
        { RoundRect::BOTTOM_RIGHT_POS, -1.0f, -1.0f } } };
    for (const auto& testCase : cases) {
        RoundRect roundRect(Rect { 0.0f, 0.0f, 50.0f, 50.0f }, 2.0f, 3.0f);
        roundRect.SetCornerRadius(testCase.corner, testCase.x, testCase.y);

        EXPECT_FALSE(roundRect.ClampToZero());

        for (int corner = RoundRect::TOP_LEFT_POS; corner < RoundRect::CORNER_NUMBER; ++corner) {
            const Point& radius = roundRect.GetCornerRadius(static_cast<RoundRect::CornerPos>(corner));
            if (corner == testCase.corner) {
                EXPECT_EQ(radius.GetX(), 0.0f);
                EXPECT_EQ(radius.GetY(), 0.0f);
            } else {
                EXPECT_EQ(radius.GetX(), 2.0f);
                EXPECT_EQ(radius.GetY(), 3.0f);
            }
        }
    }
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiMatrixHonorsMostRestrictiveSide, TestSize.Level1)
{
    struct ScaleCase {
        float width;
        float height;
        float radiusX;
        float radiusY;
        float expectedX;
        float expectedY;
    };
    const std::array<ScaleCase, 8> cases { { { 100.0f, 100.0f, 60.0f, 20.0f, 50.0f, 16.666666f },
        { 80.0f, 60.0f, 20.0f, 40.0f, 15.0f, 30.0f }, { 60.0f, 100.0f, 40.0f, 10.0f, 30.0f, 7.5f },
        { 120.0f, 80.0f, 30.0f, 50.0f, 24.0f, 40.0f }, { 100.0f, 60.0f, 20.0f, 40.0f, 15.0f, 30.0f },
        { 50.0f, 40.0f, 30.0f, 10.0f, 25.0f, 8.333333f }, { 200.0f, 60.0f, 40.0f, 50.0f, 24.0f, 30.0f },
        { 60.0f, 200.0f, 50.0f, 40.0f, 30.0f, 24.0f } } };
    for (const auto& testCase : cases) {
        RoundRect roundRect(Rect { 0.0f, 0.0f, testCase.width, testCase.height }, testCase.radiusX, testCase.radiusY);

        EXPECT_TRUE(roundRect.ScaleRadii());

        EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), testCase.expectedX, 0.0001f);
        EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), testCase.expectedY, 0.0001f);
        EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), testCase.expectedX, 0.0001f);
        EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), testCase.expectedY, 0.0001f);
        EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                      roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
            testCase.width);
        EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY() +
                      roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(),
            testCase.height);
    }
}

HWTEST_F(RoundRectAdditionalTest, AsymmetricCornersUseOneGlobalScaleWhenAnySideOverflows, TestSize.Level1)
{
    const std::vector<Point> radii { { 80.0f, 10.0f }, { 40.0f, 20.0f }, { 10.0f, 30.0f }, { 20.0f, 40.0f } };
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 80.0f }, radii);

    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 66.66667f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 8.333333f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 33.33333f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 16.66667f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 8.333333f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(), 25.0f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(), 16.66667f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 33.33333f, 0.0001f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(),
        80.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(),
        80.0f);
}

HWTEST_F(RoundRectAdditionalTest, RepeatedOffsetAndRectReplacementPreserveEveryRadius, TestSize.Level1)
{
    const std::vector<Point> radii { { 1.0f, 2.0f }, { 3.0f, 4.0f }, { 5.0f, 6.0f }, { 7.0f, 8.0f } };
    RoundRect roundRect(Rect { 2.0f, 3.0f, 42.0f, 33.0f }, radii);
    const Rect originalRect = roundRect.GetRect();

    roundRect.Offset(5.0f, -2.0f);
    roundRect.Offset(-1.0f, 7.0f);
    roundRect.SetRect(Rect { -10.0f, -20.0f, 90.0f, 60.0f });

    EXPECT_EQ(roundRect.GetRect(), Rect(-10.0f, -20.0f, 90.0f, 60.0f));
    EXPECT_NE(roundRect.GetRect(), originalRect);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS), radii[0]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS), radii[1]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS), radii[2]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS), radii[3]);
    EXPECT_FALSE(roundRect.IsSimpleRoundRect());
}

HWTEST_F(RoundRectAdditionalTest, ExactlyFittingAsymmetricCornerSumsRemainUnchanged, TestSize.Level1)
{
    const std::vector<Point> radii { { 30.0f, 20.0f }, { 70.0f, 10.0f }, { 30.0f, 70.0f }, { 70.0f, 20.0f } };
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 90.0f }, radii);

    EXPECT_FALSE(roundRect.ScaleRadii());
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS), radii[0]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS), radii[1]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS), radii[2]);
    EXPECT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS), radii[3]);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                        roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
        100.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                        roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(),
        80.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX() +
                        roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(),
        100.0f);
    EXPECT_FLOAT_EQ(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY() +
                        roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(),
        40.0f);
}

HWTEST_F(RoundRectAdditionalTest, ScaleRadiiUsesBottomAndLeftPairsWhenTheyAreMostRestrictive, TestSize.Level1)
{
    const std::vector<Point> radii { { 10.0f, 15.0f }, { 20.0f, 10.0f }, { 80.0f, 20.0f }, { 80.0f, 10.0f } };
    RoundRect roundRect(Rect { 0.0f, 0.0f, 100.0f, 80.0f }, radii);

    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX(), 6.25f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(), 9.375f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(), 12.5f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY(), 6.25f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX(), 50.0f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(), 12.5f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(), 50.0f, 0.0001f);
    EXPECT_NEAR(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY(), 6.25f, 0.0001f);
    EXPECT_FALSE(roundRect.ScaleRadii());
    EXPECT_EQ(roundRect.GetRect(), Rect(0.0f, 0.0f, 100.0f, 80.0f));
    EXPECT_FALSE(roundRect.IsSimpleRoundRect());
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::TOP_RIGHT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetY(),
        80.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::BOTTOM_RIGHT_POS).GetX() +
                  roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetX(),
        100.0f);
    EXPECT_LE(roundRect.GetCornerRadius(RoundRect::BOTTOM_LEFT_POS).GetY() +
                  roundRect.GetCornerRadius(RoundRect::TOP_LEFT_POS).GetY(),
        80.0f);
}

} // namespace Drawing
} // namespace Rosen
} // namespace OHOS
