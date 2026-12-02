/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "rosen_text/typography_style.h"

#include "modules/skparagraph/include/TextStyle.h"

namespace OHOS {
namespace Rosen {
// ELLIPSIS is a class-wide constant: comparing it can never change the result, so it stays out of
// the comparison and the field set below is the one the original implementation used.
namespace {
bool EqualsFontAttributes(const TypographyStyle& lhs, const TypographyStyle& rhs)
{
    return lhs.verticalAlignment == rhs.verticalAlignment &&
        lhs.fontWeight == rhs.fontWeight &&
        lhs.fontWidth == rhs.fontWidth &&
        lhs.fontStyle == rhs.fontStyle &&
        lhs.fontFamily == rhs.fontFamily &&
        skia::textlayout::nearlyEqual(lhs.fontSize, rhs.fontSize) &&
        skia::textlayout::nearlyEqual(lhs.heightScale, rhs.heightScale) &&
        lhs.halfLeading == rhs.halfLeading &&
        lhs.heightOnly == rhs.heightOnly &&
        lhs.useLineStyle == rhs.useLineStyle &&
        lhs.lineStyleFontWidth == rhs.lineStyleFontWidth &&
        lhs.lineStyleFontWeight == rhs.lineStyleFontWeight &&
        lhs.lineStyleFontStyle == rhs.lineStyleFontStyle &&
        lhs.lineStyleFontFamilies == rhs.lineStyleFontFamilies &&
        skia::textlayout::nearlyEqual(lhs.lineStyleFontSize, rhs.lineStyleFontSize) &&
        skia::textlayout::nearlyEqual(lhs.lineStyleHeightScale, rhs.lineStyleHeightScale) &&
        lhs.lineStyleHeightOnlyInit == rhs.lineStyleHeightOnlyInit &&
        lhs.lineStyleHeightOnly == rhs.lineStyleHeightOnly &&
        lhs.lineStyleHalfLeading == rhs.lineStyleHalfLeading &&
        skia::textlayout::nearlyEqual(lhs.lineStyleSpacingScale, rhs.lineStyleSpacingScale) &&
        lhs.lineStyleOnly == rhs.lineStyleOnly;
}

bool EqualsParagraphAttributes(const TypographyStyle& lhs, const TypographyStyle& rhs)
{
    return lhs.textAlign == rhs.textAlign &&
        lhs.textDirection == rhs.textDirection &&
        lhs.maxLines == rhs.maxLines &&
        lhs.ellipsis == rhs.ellipsis &&
        lhs.locale == rhs.locale &&
        lhs.breakStrategy == rhs.breakStrategy &&
        lhs.wordBreakType == rhs.wordBreakType &&
        lhs.ellipsisModal == rhs.ellipsisModal &&
        skia::textlayout::nearlyEqual(lhs.textSplitRatio, rhs.textSplitRatio) &&
        lhs.defaultTextStyleUid == rhs.defaultTextStyleUid &&
        lhs.tab == rhs.tab &&
        lhs.paragraphSpacing == rhs.paragraphSpacing &&
        lhs.isEndAddParagraphSpacing == rhs.isEndAddParagraphSpacing &&
        lhs.isTrailingSpaceOptimized == rhs.isTrailingSpaceOptimized &&
        lhs.compressHeadPunctuation == rhs.compressHeadPunctuation &&
        lhs.punctuationOverflow == rhs.punctuationOverflow &&
        lhs.enableAutoSpace == rhs.enableAutoSpace &&
        lhs.useLocaleForTextBreak == rhs.useLocaleForTextBreak;
}
} // namespace

bool TypographyStyle::operator==(const TypographyStyle &rhs) const
{
    // relayoutChangeBitmap tracks pending re-layout work and intentionally stays out of equality.
    return EqualsFontAttributes(*this, rhs) && EqualsParagraphAttributes(*this, rhs);
}

TextStyle TypographyStyle::GetTextStyle() const
{
    TextStyle style;
    style.fontWeight = fontWeight;
    style.fontWidth = fontWidth;
    style.fontStyle = fontStyle;
    style.fontFamilies = { fontFamily };
    style.heightScale = heightScale;
    style.halfLeading = halfLeading;
    style.heightOnly = heightOnly;
    style.locale = locale;
    style.textStyleUid = defaultTextStyleUid;

    if (fontSize >= 0) {
        style.fontSize = fontSize;
    }

    return style;
}

TextAlign TypographyStyle::GetEffectiveAlign() const
{
    if (textAlign == TextAlign::START) {
        return (textDirection == TextDirection::LTR) ? TextAlign::LEFT : TextAlign::RIGHT;
    } else if (textAlign == TextAlign::END) {
        return (textDirection == TextDirection::RTL) ? TextAlign::LEFT : TextAlign::RIGHT;
    } else {
        return textAlign;
    }
}

bool TypographyStyle::IsUnlimitedLines() const
{
    return maxLines == 1e9; // maximum number of lines
}

void TypographyStyle::SetTextStyle(TextStyle& textstyle)
{
    customTextStyle = true;
    insideTextStyle = textstyle;
}

bool TypographyStyle::IsEllipsized() const
{
    return !ellipsis.empty();
}

bool TextTab::operator==(const TextTab& rhs) const
{
    return (this->alignment == rhs.alignment) && (skia::textlayout::nearlyEqual(this->location, rhs.location));
}
} // namespace Rosen
} // namespace OHOS
