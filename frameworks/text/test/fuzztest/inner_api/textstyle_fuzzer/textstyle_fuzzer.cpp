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

#include "textstyle_fuzzer.h"

#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <vector>

#include "text_fuzz_common.h"

namespace OHOS::Rosen {
namespace {
// StyleType has 9 valid values (0-8); the loop also runs 9 to cover the default branch.
constexpr size_t STYLE_TYPE_COUNT = 9;
// TextAlign has 6 values, TextDirection has 2.
constexpr uint32_t TEXT_ALIGN_COUNT = 6;
constexpr uint32_t TEXT_DIRECTION_COUNT = 2;
constexpr size_t MAX_LOCALE_LEN = 16;
constexpr size_t MAX_ELLIPSIS_LEN = 8;
constexpr size_t MAX_FEATURE_TAG_LEN = 4;
constexpr size_t MAX_FONT_FAMILY_LEN = 12;
constexpr size_t MAX_SHADOW_COUNT = 2;

TextStyle MakeTextStyle(FuzzedDataProvider& fdp)
{
    TextStyle style;
    style.color = fdp.ConsumeIntegral<uint32_t>();
    style.decoration = static_cast<TextDecoration>(fdp.ConsumeIntegral<uint8_t>());
    style.decorationColor = fdp.ConsumeIntegral<uint32_t>();
    style.decorationStyle = static_cast<TextDecorationStyle>(fdp.ConsumeIntegral<uint8_t>());
    style.decorationThicknessScale = fdp.ConsumeFloatingPoint<double>();
    style.fontWeight = static_cast<FontWeight>(fdp.ConsumeIntegral<uint8_t>());
    style.fontWidth = static_cast<FontWidth>(fdp.ConsumeIntegral<uint8_t>());
    style.fontStyle = static_cast<FontStyle>(fdp.ConsumeIntegral<uint8_t>());
    style.baseline = static_cast<TextBaseline>(fdp.ConsumeIntegral<uint8_t>());
    style.badgeType = static_cast<TextBadgeType>(fdp.ConsumeIntegral<uint8_t>());
    style.lineHeightStyle = static_cast<LineHeightStyle>(fdp.ConsumeIntegral<uint8_t>());
    style.fontEdging = static_cast<Drawing::FontEdging>(fdp.ConsumeIntegral<uint8_t>());
    style.fontFamilies = { TextFuzz::MakeAsciiText(fdp, MAX_FONT_FAMILY_LEN) };
    style.fontSize = fdp.ConsumeFloatingPoint<double>();
    style.letterSpacing = fdp.ConsumeFloatingPoint<double>();
    style.wordSpacing = fdp.ConsumeFloatingPoint<double>();
    style.heightScale = fdp.ConsumeFloatingPoint<double>();
    style.baseLineShift = fdp.ConsumeFloatingPoint<double>();
    style.maxLineHeight = fdp.ConsumeFloatingPoint<double>();
    style.minLineHeight = fdp.ConsumeFloatingPoint<double>();
    style.halfLeading = fdp.ConsumeBool();
    style.heightOnly = fdp.ConsumeBool();
    style.isPlaceholder = fdp.ConsumeBool();
    style.ellipsisModal = static_cast<EllipsisModal>(fdp.ConsumeIntegral<uint8_t>());
    style.locale = fdp.ConsumeRandomLengthString(MAX_LOCALE_LEN);
    style.ellipsis = TextFuzz::MakeU16Text(fdp, MAX_ELLIPSIS_LEN);

    style.fontFeatures.SetFeature(fdp.ConsumeRandomLengthString(MAX_FEATURE_TAG_LEN), fdp.ConsumeIntegral<int>());
    style.fontVariations.SetAxisValue("wght", fdp.ConsumeFloatingPoint<float>(), fdp.ConsumeBool());
    size_t shadowCount = fdp.ConsumeIntegralInRange<size_t>(0, MAX_SHADOW_COUNT);
    for (size_t i = 0; i < shadowCount; i++) {
        Drawing::Point offset(fdp.ConsumeFloatingPoint<double>(), fdp.ConsumeFloatingPoint<double>());
        style.shadows.emplace_back(
            Drawing::Color(fdp.ConsumeIntegral<uint32_t>()), offset, fdp.ConsumeFloatingPoint<double>());
    }
    style.backgroundRect.color = fdp.ConsumeIntegral<uint32_t>();
    style.backgroundRect.borderColor = fdp.ConsumeIntegral<uint32_t>();
    style.backgroundRect.borderWidth = fdp.ConsumeFloatingPoint<double>();
    style.backgroundRect.leftTopRadius = fdp.ConsumeFloatingPoint<double>();
    style.backgroundRect.rightTopRadius = fdp.ConsumeFloatingPoint<double>();
    style.backgroundRect.rightBottomRadius = fdp.ConsumeFloatingPoint<double>();
    style.backgroundRect.leftBottomRadius = fdp.ConsumeFloatingPoint<double>();
    if (fdp.ConsumeBool()) {
        Drawing::Brush brush;
        brush.SetColor(fdp.ConsumeIntegral<uint32_t>());
        style.foregroundBrush = brush;
    }
    return style;
}

// Exercises the value-type helpers that are only reachable through the style objects.
void CheckStyleAttributes(TextStyle& style)
{
    (void)style.fontFeatures.GetFeatureSettings();
    (void)style.fontFeatures.GetFontFeatures();
    FontFeatures features = style.fontFeatures;
    (void)(features == style.fontFeatures);
    features.Clear();

    (void)style.fontVariations.GetAxisValues();
    FontVariations variations = style.fontVariations;
    (void)(variations == style.fontVariations);
    variations.Clear();

    for (const auto& shadow : style.shadows) {
        (void)shadow.HasShadow();
        (void)(shadow == shadow);
        (void)(shadow != shadow);
    }
    (void)(style.backgroundRect == style.backgroundRect);
    (void)(style.backgroundRect != style.backgroundRect);
    (void)style.GetFontTypefaces();
    style.SetFontTypefaces(style.GetFontTypefaces());
}

void CompareTextStyles(FuzzedDataProvider& fdp)
{
    TextStyle styleA = MakeTextStyle(fdp);
    TextStyle styleB = MakeTextStyle(fdp);
    (void)(styleA == styleB);
    (void)styleA.EqualByFonts(styleB);
    (void)styleB.EqualByFonts(styleA);
    for (size_t type = 0; type <= STYLE_TYPE_COUNT; type++) {
        (void)styleA.MatchOneAttribute(static_cast<StyleType>(type), styleB);
    }
    CheckStyleAttributes(styleA);

    TextStyle placeholderA;
    TextStyle placeholderB;
    placeholderA.isPlaceholder = true;
    placeholderB.isPlaceholder = true;
    (void)placeholderA.EqualByFonts(placeholderB);
    (void)(placeholderA == placeholderB);
}

void CompareTypographyStyles(FuzzedDataProvider& fdp)
{
    TypographyStyle styleA;
    styleA.textAlign = static_cast<TextAlign>(TextFuzz::Pick(fdp, TEXT_ALIGN_COUNT));
    styleA.textDirection = static_cast<TextDirection>(TextFuzz::Pick(fdp, TEXT_DIRECTION_COUNT));
    styleA.maxLines = fdp.ConsumeIntegral<size_t>();
    styleA.ellipsis = TextFuzz::MakeU16Text(fdp, MAX_ELLIPSIS_LEN);
    styleA.locale = fdp.ConsumeRandomLengthString(MAX_LOCALE_LEN);
    styleA.fontFamily = TextFuzz::MakeAsciiText(fdp, MAX_FONT_FAMILY_LEN);
    styleA.fontSize = fdp.ConsumeFloatingPoint<double>();
    styleA.heightScale = fdp.ConsumeFloatingPoint<double>();
    styleA.tab = TextTab(styleA.textAlign, fdp.ConsumeFloatingPoint<float>());

    TypographyStyle styleB = styleA;
    styleB.tab = TextTab(styleA.tab.alignment, styleA.tab.location);
    (void)(styleA == styleB);
    (void)(styleA.tab == styleB.tab);
    (void)styleA.GetEffectiveAlign();
    (void)styleA.IsUnlimitedLines();
    (void)styleA.IsEllipsized();
    (void)styleA.Ellipsized();

    TextStyle derived = styleA.GetTextStyle();
    styleB.SetTextStyle(derived);
    (void)(styleA == styleB);
}

void TextStyleFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    CompareTextStyles(fdp);
    CompareTypographyStyles(fdp);
}
} // namespace

void RunTextStyleFuzzTest(const uint8_t* data, size_t size)
{
    TextStyleFuzzTest(data, size);
}
} // namespace OHOS::Rosen

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::RunTextStyleFuzzTest(data, size);
    return 0;
}
