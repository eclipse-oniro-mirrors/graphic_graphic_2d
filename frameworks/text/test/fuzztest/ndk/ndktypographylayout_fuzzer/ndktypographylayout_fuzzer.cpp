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

#include "ndktypographylayout_fuzzer.h"

#include <cstddef>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>

namespace OHOS::Rosen::Drawing {
namespace {
constexpr size_t MAX_LAYOUT_WIDTH = 200;
constexpr size_t MAX_ENCODED_TEXT_BYTES = 32;
constexpr size_t FONT_SIZE_MOD_BASE = 200;

void SetGlobalTextOptions(FuzzedDataProvider& fdp)
{
    // Both valid enums and out of range values go through the global setters.
    OH_Drawing_SetTextHighContrast(static_cast<OH_Drawing_TextHighContrast>(fdp.ConsumeIntegral<uint8_t>()));
    OH_Drawing_SetTextUndefinedGlyphDisplay(
        static_cast<OH_Drawing_TextUndefinedGlyphDisplay>(fdp.ConsumeIntegral<uint8_t>()));
}

// A fixed valid text keeps the layout path reachable, and the UTF-16 encoded text adds input
// diversity without going through the UTF-8 validation that would drop random bytes.
OH_Drawing_Typography* BuildTypography(FuzzedDataProvider& fdp, OH_Drawing_TypographyCreate** outHandler,
    OH_Drawing_FontCollection** outCollection, OH_Drawing_TypographyStyle** outTypoStyle,
    OH_Drawing_TextStyle** outTextStyle)
{
    const double fontSize = static_cast<double>(fdp.ConsumeIntegral<uint32_t>() % FONT_SIZE_MOD_BASE);
    OH_Drawing_TypographyStyle* typoStyle = OH_Drawing_CreateTypographyStyle();
    OH_Drawing_TextStyle* textStyle = OH_Drawing_CreateTextStyle();
    OH_Drawing_FontCollection* fontCollection = OH_Drawing_CreateFontCollection();
    OH_Drawing_TypographyCreate* handler = OH_Drawing_CreateTypographyHandler(typoStyle, fontCollection);
    OH_Drawing_SetTextStyleFontWeight(textStyle, FONT_WEIGHT_400);
    OH_Drawing_SetTextStyleFontSize(textStyle, fontSize);
    const char* fontFamilies[] = { "Roboto" };
    OH_Drawing_SetTextStyleFontFamilies(textStyle, 1, fontFamilies);
    OH_Drawing_TypographyHandlerPushTextStyle(handler, textStyle);

    const std::string text = "Hello World 测试文本 layout with constraints";
    OH_Drawing_TypographyHandlerAddText(handler, text.c_str());
    std::string encodedBytes = fdp.ConsumeBytesAsString(MAX_ENCODED_TEXT_BYTES);
    encodedBytes.resize(encodedBytes.size() - encodedBytes.size() % sizeof(char16_t));
    OH_Drawing_TypographyHandlerAddEncodedText(handler, encodedBytes.c_str(), encodedBytes.size(), TEXT_ENCODING_UTF16);

    OH_Drawing_Typography* typography = OH_Drawing_CreateTypography(handler);
    if (typography != nullptr) {
        OH_Drawing_TypographyLayout(typography, MAX_LAYOUT_WIDTH);
    }
    *outHandler = handler;
    *outCollection = fontCollection;
    *outTypoStyle = typoStyle;
    *outTextStyle = textStyle;
    return typography;
}

void LayoutWithConstraintsFuzz(OH_Drawing_Typography* typography, FuzzedDataProvider& fdp)
{
    OH_Drawing_TypographyLayoutWithConstraintsWithBuffer(nullptr, { 0, 0 }, nullptr, nullptr);
    OH_Drawing_TypographyLayoutWithConstraintsWithBuffer(typography, { 0, 0 }, nullptr, nullptr);

    OH_Drawing_RectSize constraintsRect;
    constraintsRect.width = static_cast<double>(fdp.ConsumeIntegral<uint32_t>() % MAX_LAYOUT_WIDTH);
    constraintsRect.height = static_cast<double>(fdp.ConsumeIntegral<uint32_t>() % MAX_LAYOUT_WIDTH);
    OH_Drawing_Array* fitStrRangeArr = nullptr;
    size_t fitStrRangeArrayLen = 0;
    OH_Drawing_RectSize actualSize = OH_Drawing_TypographyLayoutWithConstraintsWithBuffer(
        typography, constraintsRect, &fitStrRangeArr, &fitStrRangeArrayLen);
    (void)actualSize;

    if (fitStrRangeArr != nullptr) {
        for (size_t i = 0; i < fitStrRangeArrayLen; i++) {
            OH_Drawing_Range* range = OH_Drawing_GetRangeByArrayIndex(fitStrRangeArr, i);
            if (range != nullptr) {
                (void)OH_Drawing_GetStartFromRange(range);
                (void)OH_Drawing_GetEndFromRange(range);
            }
        }
        (void)OH_Drawing_GetRangeByArrayIndex(fitStrRangeArr, fdp.ConsumeIntegral<size_t>());
        (void)OH_Drawing_GetRangeByArrayIndex(nullptr, 0);
        OH_Drawing_ReleaseArrayBuffer(fitStrRangeArr);
    }
    OH_Drawing_ReleaseArrayBuffer(nullptr);
}

void GlyphRangeFuzz(OH_Drawing_Typography* typography, FuzzedDataProvider& fdp)
{
    OH_Drawing_TextEncoding encoding = static_cast<OH_Drawing_TextEncoding>(fdp.ConsumeIntegral<uint8_t>());
    const size_t rangeStart = fdp.ConsumeIntegral<size_t>();
    const size_t rangeEnd = fdp.ConsumeIntegral<size_t>();

    // actualCharacterRange is nullptr.
    OH_Drawing_Range* glyphRange = OH_Drawing_TypographyGetGlyphRangeForCharacterRangeWithBuffer(
        typography, rangeStart, rangeEnd, nullptr, TEXT_ENCODING_UTF8);
    if (glyphRange != nullptr) {
        OH_Drawing_ReleaseRangeBuffer(glyphRange);
    }
    OH_Drawing_ReleaseRangeBuffer(nullptr);

    // actualCharacterRange is provided.
    OH_Drawing_Range* actualCharacterRange = nullptr;
    glyphRange = OH_Drawing_TypographyGetGlyphRangeForCharacterRangeWithBuffer(
        typography, rangeStart, rangeEnd, &actualCharacterRange, encoding);
    if (glyphRange != nullptr) {
        OH_Drawing_ReleaseRangeBuffer(glyphRange);
    }
    OH_Drawing_ReleaseRangeBuffer(actualCharacterRange);

    // start is not smaller than end.
    (void)OH_Drawing_TypographyGetGlyphRangeForCharacterRangeWithBuffer(
        typography, rangeEnd, rangeEnd, nullptr, TEXT_ENCODING_UTF16);

    // Reverse direction: character range from glyph range.
    OH_Drawing_Range* characterRange = OH_Drawing_TypographyGetCharacterRangeForGlyphRangeWithBuffer(
        typography, rangeStart, rangeEnd, nullptr, TEXT_ENCODING_UTF8);
    if (characterRange != nullptr) {
        OH_Drawing_ReleaseRangeBuffer(characterRange);
    }
    OH_Drawing_Range* reverseRange = OH_Drawing_TypographyGetCharacterRangeForGlyphRangeWithBuffer(
        typography, rangeStart, rangeEnd, nullptr, encoding);
    if (reverseRange != nullptr) {
        OH_Drawing_ReleaseRangeBuffer(reverseRange);
    }
}

void TypographyLayoutFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    SetGlobalTextOptions(fdp);

    OH_Drawing_TypographyCreate* handler = nullptr;
    OH_Drawing_FontCollection* fontCollection = nullptr;
    OH_Drawing_TypographyStyle* typoStyle = nullptr;
    OH_Drawing_TextStyle* textStyle = nullptr;
    OH_Drawing_Typography* typography = BuildTypography(fdp, &handler, &fontCollection, &typoStyle, &textStyle);

    LayoutWithConstraintsFuzz(typography, fdp);
    GlyphRangeFuzz(typography, fdp);
    LayoutWithConstraintsFuzz(nullptr, fdp);
    GlyphRangeFuzz(nullptr, fdp);

    OH_Drawing_DestroyTypography(typography);
    OH_Drawing_DestroyTypographyHandler(handler);
    OH_Drawing_DestroyFontCollection(fontCollection);
    OH_Drawing_DestroyTypographyStyle(typoStyle);
    OH_Drawing_DestroyTextStyle(textStyle);
}
} // namespace

void RunNdkTypographyLayoutFuzzTest(const uint8_t* data, size_t size)
{
    TypographyLayoutFuzzTest(data, size);
}
} // namespace OHOS::Rosen::Drawing

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::Drawing::RunNdkTypographyLayoutFuzzTest(data, size);
    return 0;
}
