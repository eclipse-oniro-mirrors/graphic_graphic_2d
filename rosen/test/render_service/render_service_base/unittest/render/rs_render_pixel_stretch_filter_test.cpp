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

#include <type_traits>
#include <limits>
#include <memory>

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-tag.h"
#include "message_parcel.h"

#include "common/rs_vector4.h"
#include "effect/rs_render_filter_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSPixelStretchRenderFilterTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: CalcDrawRectPixelStretchOutset
 * @tc.desc: CalcRect DRAW expands for positive stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectPixelStretchOutset, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(10.f);
    filter->Setter<PixelStretchTopRenderTag>(20.f);
    filter->Setter<PixelStretchRightRenderTag>(30.f);
    filter->Setter<PixelStretchBottomRenderTag>(40.f);

    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(drawRect.GetLeft(), -10.f);
    EXPECT_FLOAT_EQ(drawRect.GetTop(), -20.f);
    // The trailing one pixel is a device pixel, dropped later in RenderFilter, so the local rect keeps its full size.
    EXPECT_FLOAT_EQ(drawRect.GetWidth(), 140.f);  // 100 + 10 + 30
    EXPECT_FLOAT_EQ(drawRect.GetHeight(), 160.f); // 100 + 20 + 40
}

/**
 * @tc.name: CalcDrawRectPixelStretchPercent
 * @tc.desc: CalcRect DRAW scales percent values by the input rect size.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectPixelStretchPercent, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchPercentLeftRenderTag>(0.5f);

    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(drawRect.GetLeft(), -50.f);  // 100 * 0.5
    EXPECT_FLOAT_EQ(drawRect.GetWidth(), 150.f); // 100 + 50
}

/**
 * @tc.name: CalcDrawRectPixelStretchKeepsFractionalEdges
 * @tc.desc: Fractional percent edges stay fractional; the rounding happens in device space.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectPixelStretchKeepsFractionalEdges, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchPercentLeftRenderTag>(0.1234f);
    filter->Setter<PixelStretchPercentRightRenderTag>(0.1234f);

    // 0.1234 * 100 is 12.34 pixels and stays fractional here.
    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(drawRect.GetLeft(), -12.34f);
    EXPECT_FLOAT_EQ(drawRect.GetWidth(), 124.68f);
}

/**
 * @tc.name: CalcDrawRectPixelStretchKeepsFractionalBounds
 * @tc.desc: Draw rect edges stay fractional when origin and percent bands are fractional.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectPixelStretchKeepsFractionalBounds, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchPercentLeftRenderTag>(0.1f);
    filter->Setter<PixelStretchPercentTopRenderTag>(0.1f);
    filter->Setter<PixelStretchPercentBottomRenderTag>(0.097f);

    RectF bounds(100.5f, 50.5f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(drawRect.GetLeft(), 90.5f);    // 100.5 - 10
    EXPECT_FLOAT_EQ(drawRect.GetTop(), 40.5f);     // 50.5 - 10
    EXPECT_FLOAT_EQ(drawRect.GetWidth(), 110.f);   // 200.5 - 90.5
    EXPECT_FLOAT_EQ(drawRect.GetHeight(), 119.7f); // 160.2 - 40.5
}

/**
 * @tc.name: CalcDrawRectMixedSign
 * @tc.desc: CalcRect DRAW returns the full node rect for mixed signs.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectMixedSign, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(10.f);
    filter->Setter<PixelStretchBottomRenderTag>(-10.f);

    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_EQ(drawRect, RectF(0.f, 0.f, 100.f, 100.f));
}

/**
 * @tc.name: CalcDrawRectAllNegative
 * @tc.desc: CalcRect DRAW returns the full node rect for an all-negative stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectAllNegative, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(-10.f);
    filter->Setter<PixelStretchBottomRenderTag>(-10.f);

    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_EQ(drawRect, RectF(0.f, 0.f, 100.f, 100.f));
}

/**
 * @tc.name: CalcSnapshotRectKeepsFullLocalRect
 * @tc.desc: The snapshot keeps its local rect; the trailing row and column are dropped in device space.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcSnapshotRectKeepsFullLocalRect, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(10.f);

    RectF bounds(0.f, 0.f, 100.f, 100.f);
    RectF snapshotRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::SNAPSHOT);
    EXPECT_EQ(snapshotRect, RectF(0.f, 0.f, 100.f, 100.f));
}

/**
 * @tc.name: CreateRenderPixelStretchFilter
 * @tc.desc: The render factory creates a pixel stretch filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CreateRenderPixelStretchFilter, TestSize.Level1)
{
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH);
    ASSERT_NE(filter, nullptr);
    EXPECT_EQ(filter->GetType(), RSNGEffectType::PIXEL_STRETCH);
}

/**
 * @tc.name: PixelStretchFilterMarshallingRoundTrip
 * @tc.desc: A single filter survives marshalling round trip.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, PixelStretchFilterMarshallingRoundTrip, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(1.5f);
    filter->Setter<PixelStretchTopRenderTag>(2.5f);
    filter->Setter<PixelStretchRightRenderTag>(3.5f);
    filter->Setter<PixelStretchBottomRenderTag>(4.5f);
    filter->Setter<PixelStretchTileModeRenderTag>(2);

    MessageParcel parcel;
    ASSERT_TRUE(filter->Marshalling(parcel));
    parcel.RewindRead(0);
    std::shared_ptr<RSNGRenderFilterBase> restored = nullptr;
    ASSERT_TRUE(RSNGRenderFilterBase::Unmarshalling(parcel, restored));
    ASSERT_NE(restored, nullptr);
    ASSERT_EQ(restored->GetType(), RSNGEffectType::PIXEL_STRETCH);

    auto restoredPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(restored);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchLeftRenderTag>()->Get(), 1.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchTopRenderTag>()->Get(), 2.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchRightRenderTag>()->Get(), 3.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchBottomRenderTag>()->Get(), 4.5f);
    EXPECT_EQ(restoredPs->Getter<PixelStretchTileModeRenderTag>()->Get(), 2);
}

/**
 * @tc.name: PixelStretchPercentFilterMarshallingRoundTrip
 * @tc.desc: A percent filter survives marshalling round trip.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, PixelStretchPercentFilterMarshallingRoundTrip, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchPercentLeftRenderTag>(1.5f);
    filter->Setter<PixelStretchPercentTopRenderTag>(2.5f);
    filter->Setter<PixelStretchPercentRightRenderTag>(3.5f);
    filter->Setter<PixelStretchPercentBottomRenderTag>(4.5f);
    filter->Setter<PixelStretchPercentTileModeRenderTag>(2);

    MessageParcel parcel;
    ASSERT_TRUE(filter->Marshalling(parcel));
    parcel.RewindRead(0);
    std::shared_ptr<RSNGRenderFilterBase> restored = nullptr;
    ASSERT_TRUE(RSNGRenderFilterBase::Unmarshalling(parcel, restored));
    ASSERT_NE(restored, nullptr);
    ASSERT_EQ(restored->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);

    auto restoredPs = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(restored);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchPercentLeftRenderTag>()->Get(), 1.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchPercentTopRenderTag>()->Get(), 2.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchPercentRightRenderTag>()->Get(), 3.5f);
    EXPECT_FLOAT_EQ(restoredPs->Getter<PixelStretchPercentBottomRenderTag>()->Get(), 4.5f);
    EXPECT_EQ(restoredPs->Getter<PixelStretchPercentTileModeRenderTag>()->Get(), 2);
}

/**
 * @tc.name: IsPixelStretchValidWithNull
 * @tc.desc: A null filter is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithNull, TestSize.Level1)
{
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(nullptr));
    // Non-pixel-stretch filters are rejected by IsPixelStretchValid.
    auto blur = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(blur, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(blur));

    // An all-zero pixel stretch is invalid.
    auto zeroFilter = RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH);
    ASSERT_NE(zeroFilter, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(zeroFilter));
}

/**
 * @tc.name: IsPixelStretchValidWithNonPixelStretch
 * @tc.desc: Non-pixel-stretch filters are rejected by IsPixelStretchValid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithNonPixelStretch, TestSize.Level1)
{
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(filter, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(filter));
}

/**
 * @tc.name: IsPixelStretchValidWithZeroPixelStretch
 * @tc.desc: An all-zero pixel stretch filter is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithZeroPixelStretch, TestSize.Level1)
{
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH);
    ASSERT_NE(filter, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(filter));
}

/**
 * @tc.name: IsPixelStretchValidWithMixedSignPixelStretch
 * @tc.desc: A mixed-sign pixel stretch filter is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithMixedSignPixelStretch, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(5.f);
    filter->Setter<PixelStretchBottomRenderTag>(-5.f);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(filter));
}

/**
 * @tc.name: IsPixelStretchValidWithPositivePixelStretch
 * @tc.desc: A positive pixel stretch filter is valid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithPositivePixelStretch, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(filter));
}

/**
 * @tc.name: IsPixelStretchValidWithNegativePixelStretch
 * @tc.desc: A negative pixel stretch filter is valid.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithNegativePixelStretch, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(-5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(filter));
}

/**
 * @tc.name: GetValidPixelStretchParamsWithNull
 * @tc.desc: Reading pixel stretch params from a null filter fails.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsWithNull, TestSize.Level1)
{
    Vector4f size;
    int32_t tileMode = 0;
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(nullptr, 100.f, 100.f, size, tileMode));
}

/**
 * @tc.name: GetValidPixelStretchParamsWithNonPixelStretch
 * @tc.desc: Reading pixel stretch params from another filter type fails.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsWithNonPixelStretch, TestSize.Level1)
{
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(filter, nullptr);
    Vector4f size;
    int32_t tileMode = 0;
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(filter, 100.f, 100.f, size, tileMode));
}

/**
 * @tc.name: GetValidPixelStretchParamsAbsolute
 * @tc.desc: Absolute stretch values are returned as-is together with the tile mode.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsAbsolute, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(1.f);
    filter->Setter<PixelStretchTopRenderTag>(2.f);
    filter->Setter<PixelStretchRightRenderTag>(3.f);
    filter->Setter<PixelStretchBottomRenderTag>(4.f);
    filter->Setter<PixelStretchTileModeRenderTag>(2);

    Vector4f size;
    int32_t tileMode = 0;
    EXPECT_TRUE(RSNGRenderFilterHelper::GetValidPixelStretchParams(filter, 100.f, 200.f, size, tileMode));
    EXPECT_FLOAT_EQ(size.x_, 1.f);
    EXPECT_FLOAT_EQ(size.y_, 2.f);
    EXPECT_FLOAT_EQ(size.z_, 3.f);
    EXPECT_FLOAT_EQ(size.w_, 4.f);
    EXPECT_EQ(tileMode, 2);
}

/**
 * @tc.name: GetValidPixelStretchParamsPercent
 * @tc.desc: Percent stretch values are scaled by the given width and height.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsPercent, TestSize.Level1)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchPercentLeftRenderTag>(0.5f);
    filter->Setter<PixelStretchPercentTopRenderTag>(0.25f);
    filter->Setter<PixelStretchPercentRightRenderTag>(0.5f);
    filter->Setter<PixelStretchPercentBottomRenderTag>(0.25f);

    Vector4f size;
    int32_t tileMode = 0;
    EXPECT_TRUE(RSNGRenderFilterHelper::GetValidPixelStretchParams(filter, 100.f, 200.f, size, tileMode));
    EXPECT_FLOAT_EQ(size.x_, 50.f);
    EXPECT_FLOAT_EQ(size.y_, 50.f);
    EXPECT_FLOAT_EQ(size.z_, 50.f);
    EXPECT_FLOAT_EQ(size.w_, 50.f);
}

namespace {
constexpr float NON_FINITE_FACTOR = std::numeric_limits<float>::quiet_NaN();

// All four factors valid, so a single non-finite one is the only reason a check may fail.
template<typename Filter = RSNGRenderPixelStretchFilter>
std::shared_ptr<Filter> MakeUnitPixelStretchFilter()
{
    constexpr auto type = std::is_same_v<Filter, RSNGRenderPixelStretchPercentFilter>
        ? RSNGEffectType::PIXEL_STRETCH_PERCENT : RSNGEffectType::PIXEL_STRETCH;
    auto filter = std::static_pointer_cast<Filter>(RSNGRenderFilterBase::Create(type));
    if (filter == nullptr) {
        return nullptr;
    }
    filter->template Setter<std::conditional_t<type == RSNGEffectType::PIXEL_STRETCH_PERCENT,
        PixelStretchPercentLeftRenderTag, PixelStretchLeftRenderTag>>(1.f);
    filter->template Setter<std::conditional_t<type == RSNGEffectType::PIXEL_STRETCH_PERCENT,
        PixelStretchPercentTopRenderTag, PixelStretchTopRenderTag>>(1.f);
    filter->template Setter<std::conditional_t<type == RSNGEffectType::PIXEL_STRETCH_PERCENT,
        PixelStretchPercentRightRenderTag, PixelStretchRightRenderTag>>(1.f);
    filter->template Setter<std::conditional_t<type == RSNGEffectType::PIXEL_STRETCH_PERCENT,
        PixelStretchPercentBottomRenderTag, PixelStretchBottomRenderTag>>(1.f);
    return filter;
}

void ExpectDrawRectKept(const std::shared_ptr<RSNGRenderPixelStretchFilter>& filter, const RectF& bounds)
{
    const RectF drawRect = RSNGRenderFilterHelper::CalcRect(filter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(drawRect.GetLeft(), bounds.GetLeft());
    EXPECT_FLOAT_EQ(drawRect.GetTop(), bounds.GetTop());
    EXPECT_FLOAT_EQ(drawRect.GetWidth(), bounds.GetWidth());
    EXPECT_FLOAT_EQ(drawRect.GetHeight(), bounds.GetHeight());
}
} // namespace

/**
 * @tc.name: CalcDrawRectWithNonFinitePixelStretch
 * @tc.desc: A non-finite factor at any position must not turn the draw rect into a NaN rect.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectWithNonFinitePixelStretch, TestSize.Level1)
{
    const RectF bounds(0.f, 0.f, 100.f, 100.f);

    auto left = MakeUnitPixelStretchFilter();
    left->Setter<PixelStretchLeftRenderTag>(NON_FINITE_FACTOR);
    ExpectDrawRectKept(left, bounds);

    auto top = MakeUnitPixelStretchFilter();
    top->Setter<PixelStretchTopRenderTag>(NON_FINITE_FACTOR);
    ExpectDrawRectKept(top, bounds);

    auto right = MakeUnitPixelStretchFilter();
    right->Setter<PixelStretchRightRenderTag>(NON_FINITE_FACTOR);
    ExpectDrawRectKept(right, bounds);

    auto bottom = MakeUnitPixelStretchFilter();
    bottom->Setter<PixelStretchBottomRenderTag>(NON_FINITE_FACTOR);
    ExpectDrawRectKept(bottom, bounds);

    // A finite filter still expands, so the guard above is not swallowed by another early out.
    const RectF expanded = RSNGRenderFilterHelper::CalcRect(
        MakeUnitPixelStretchFilter(), bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(expanded.GetLeft(), -1.f);
}

/**
 * @tc.name: IsPixelStretchValidWithNonFinitePixelStretch
 * @tc.desc: NaN and infinity are rejected at every position before the sign checks, which would accept NaN.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithNonFinitePixelStretch, TestSize.Level1)
{
    auto left = MakeUnitPixelStretchFilter();
    left->Setter<PixelStretchLeftRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(left));

    auto top = MakeUnitPixelStretchFilter();
    top->Setter<PixelStretchTopRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(top));

    auto right = MakeUnitPixelStretchFilter();
    right->Setter<PixelStretchRightRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(right));

    auto bottomInfinity = MakeUnitPixelStretchFilter();
    bottomInfinity->Setter<PixelStretchBottomRenderTag>(std::numeric_limits<float>::infinity());
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(bottomInfinity));

    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(MakeUnitPixelStretchFilter()));
}

/**
 * @tc.name: GetValidPixelStretchParamsWithNonFinitePercent
 * @tc.desc: The percent conversion must not hand a non-finite band size to the fuse or dump paths.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsWithNonFinitePercent, TestSize.Level1)
{
    Vector4f size;
    int32_t tileMode = 0;

    auto left = MakeUnitPixelStretchFilter<RSNGRenderPixelStretchPercentFilter>();
    left->Setter<PixelStretchPercentLeftRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(left, 100.f, 200.f, size, tileMode));

    auto top = MakeUnitPixelStretchFilter<RSNGRenderPixelStretchPercentFilter>();
    top->Setter<PixelStretchPercentTopRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(top, 100.f, 200.f, size, tileMode));

    auto right = MakeUnitPixelStretchFilter<RSNGRenderPixelStretchPercentFilter>();
    right->Setter<PixelStretchPercentRightRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(right, 100.f, 200.f, size, tileMode));

    auto bottom = MakeUnitPixelStretchFilter<RSNGRenderPixelStretchPercentFilter>();
    bottom->Setter<PixelStretchPercentBottomRenderTag>(NON_FINITE_FACTOR);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(bottom, 100.f, 200.f, size, tileMode));
}

/**
 * @tc.name: GetValidPixelStretchParamsRejectsZeroAndMixedSign
 * @tc.desc: Near-zero and mixed-sign stretches fail without mutating output parameters.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, GetValidPixelStretchParamsRejectsZeroAndMixedSign, TestSize.Level1)
{
    Vector4f size(9.f, 9.f, 9.f, 9.f);
    int32_t tileMode = 7;

    auto zero = RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH);
    ASSERT_NE(zero, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(zero, 100.f, 200.f, size, tileMode));

    auto nearZero = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(nearZero, nullptr);
    nearZero->Setter<PixelStretchLeftRenderTag>(1e-6f);
    nearZero->Setter<PixelStretchTileModeRenderTag>(1);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(nearZero, 100.f, 200.f, size, tileMode));

    auto percentZeroBounds = MakeUnitPixelStretchFilter<RSNGRenderPixelStretchPercentFilter>();
    ASSERT_NE(percentZeroBounds, nullptr);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(percentZeroBounds, 0.f, 0.f, size, tileMode));

    auto mixed = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(mixed, nullptr);
    mixed->Setter<PixelStretchLeftRenderTag>(5.f);
    mixed->Setter<PixelStretchRightRenderTag>(-5.f);
    mixed->Setter<PixelStretchTileModeRenderTag>(2);
    EXPECT_FALSE(RSNGRenderFilterHelper::GetValidPixelStretchParams(mixed, 100.f, 200.f, size, tileMode));

    EXPECT_EQ(size, Vector4f(9.f, 9.f, 9.f, 9.f));
    EXPECT_EQ(tileMode, 7);

    auto validNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(validNeg, nullptr);
    validNeg->Setter<PixelStretchLeftRenderTag>(-5.f);
    validNeg->Setter<PixelStretchTileModeRenderTag>(1);
    EXPECT_TRUE(RSNGRenderFilterHelper::GetValidPixelStretchParams(validNeg, 100.f, 200.f, size, tileMode));
    EXPECT_EQ(size, Vector4f(-5.f, 0.f, 0.f, 0.f));
    EXPECT_EQ(tileMode, 1);
}

/**
 * @tc.name: IsPixelStretchValidWithSingleAxisStretch
 * @tc.desc: Each single positive or negative side alone is valid, covering every short-circuit term.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidWithSingleAxisStretch, TestSize.Level1)
{
    auto topPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    topPos->Setter<PixelStretchTopRenderTag>(5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(topPos));

    auto rightPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    rightPos->Setter<PixelStretchRightRenderTag>(5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(rightPos));

    auto bottomPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    bottomPos->Setter<PixelStretchBottomRenderTag>(5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(bottomPos));

    auto topNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    topNeg->Setter<PixelStretchTopRenderTag>(-5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(topNeg));

    auto rightNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    rightNeg->Setter<PixelStretchRightRenderTag>(-5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(rightNeg));

    auto bottomNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    bottomNeg->Setter<PixelStretchBottomRenderTag>(-5.f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(bottomNeg));
}

/**
 * @tc.name: CalcDrawRectSingleAxisAndZero
 * @tc.desc: Zero and single-axis negative stretches keep bounds while single-axis positive stretches expand.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, CalcDrawRectSingleAxisAndZero, TestSize.Level1)
{
    const RectF bounds(0.f, 0.f, 100.f, 100.f);

    auto zero = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ExpectDrawRectKept(zero, bounds);

    auto topPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    topPos->Setter<PixelStretchTopRenderTag>(10.f);
    EXPECT_EQ(RSNGRenderFilterHelper::CalcRect(topPos, bounds, EffectRectType::DRAW), RectF(0.f, -10.f, 100.f, 110.f));

    auto rightPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    rightPos->Setter<PixelStretchRightRenderTag>(10.f);
    EXPECT_EQ(
        RSNGRenderFilterHelper::CalcRect(rightPos, bounds, EffectRectType::DRAW), RectF(0.f, 0.f, 110.f, 100.f));

    auto bottomPos = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    bottomPos->Setter<PixelStretchBottomRenderTag>(10.f);
    EXPECT_EQ(
        RSNGRenderFilterHelper::CalcRect(bottomPos, bounds, EffectRectType::DRAW), RectF(0.f, 0.f, 100.f, 110.f));

    auto topNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    topNeg->Setter<PixelStretchTopRenderTag>(-10.f);
    ExpectDrawRectKept(topNeg, bounds);

    auto rightNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    rightNeg->Setter<PixelStretchRightRenderTag>(-10.f);
    ExpectDrawRectKept(rightNeg, bounds);
}

/**
 * @tc.name: IsPixelStretchValidUsesEpsThreshold
 * @tc.desc: IsPixelStretchValid applies the 1e-5f threshold to reject near-zero stretches.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, IsPixelStretchValidUsesEpsThreshold, TestSize.Level1)
{
    auto pxSmall = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(pxSmall, nullptr);
    pxSmall->Setter<PixelStretchRightRenderTag>(0.000005f);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(pxSmall));

    auto pxSmallNeg = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(pxSmallNeg, nullptr);
    pxSmallNeg->Setter<PixelStretchRightRenderTag>(-0.000005f);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(pxSmallNeg));

    auto pxValid = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(pxValid, nullptr);
    pxValid->Setter<PixelStretchRightRenderTag>(0.00002f);
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(pxValid));

    auto mixedSmall = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(mixedSmall, nullptr);
    mixedSmall->Setter<PixelStretchLeftRenderTag>(5e-4f);
    mixedSmall->Setter<PixelStretchRightRenderTag>(-5e-4f);
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(mixedSmall));
}

/**
 * @tc.name: PercentStretchThresholdUsesRealBounds
 * @tc.desc: Percentage stretch converts with real bounds before the 1e-5f threshold and matches equivalent pixels.
 * @tc.type: FUNC
 */
HWTEST_F(RSPixelStretchRenderFilterTest, PercentStretchThresholdUsesRealBounds, TestSize.Level1)
{
    const RectF bounds(0.f, 0.f, 1000.f, 100.f);
    auto pctFilter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(pctFilter, nullptr);
    pctFilter->Setter<PixelStretchPercentRightRenderTag>(0.000005f);

    auto absFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(absFilter, nullptr);
    absFilter->Setter<PixelStretchRightRenderTag>(0.005f);

    auto tinyAbsFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(tinyAbsFilter, nullptr);
    tinyAbsFilter->Setter<PixelStretchRightRenderTag>(0.000005f);

    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(pctFilter, bounds.GetWidth(), bounds.GetHeight()));
    EXPECT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(absFilter, bounds.GetWidth(), bounds.GetHeight()));
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(tinyAbsFilter, bounds.GetWidth(), bounds.GetHeight()));
    EXPECT_FALSE(RSNGRenderFilterHelper::IsPixelStretchValid(pctFilter, 1.f, bounds.GetHeight()));

    const RectF pctDrawRect = RSNGRenderFilterHelper::CalcRect(pctFilter, bounds, EffectRectType::DRAW);
    const RectF absDrawRect = RSNGRenderFilterHelper::CalcRect(absFilter, bounds, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(pctDrawRect.GetWidth(), absDrawRect.GetWidth());
    EXPECT_FLOAT_EQ(pctDrawRect.GetWidth(), 1000.005f);
    EXPECT_FLOAT_EQ(pctDrawRect.GetHeight(), bounds.GetHeight());
    const RectF narrowBounds(0.f, 0.f, 1.f, 100.f);
    EXPECT_FLOAT_EQ(
        RSNGRenderFilterHelper::CalcRect(tinyAbsFilter, narrowBounds, EffectRectType::DRAW).GetWidth(), 1.f);
    EXPECT_FLOAT_EQ(
        RSNGRenderFilterHelper::CalcRect(pctFilter, narrowBounds, EffectRectType::DRAW).GetWidth(), 1.f);
}

} // namespace OHOS::Rosen
