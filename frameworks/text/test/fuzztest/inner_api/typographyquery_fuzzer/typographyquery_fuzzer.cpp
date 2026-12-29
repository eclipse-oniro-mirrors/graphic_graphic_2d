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

#include "typographyquery_fuzzer.h"

#include <cstdint>
#include <functional>
#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <vector>

#include "text_fuzz_common.h"

namespace OHOS::Rosen {
namespace {
constexpr size_t TEST_MAX_LINES = 2;
constexpr double TEST_FONT_SIZE = 30.0;
constexpr double MAX_LAYOUT_WIDTH = 2000.0;
constexpr double MIN_LAYOUT_WIDTH = 1.0;
constexpr double PLACEHOLDER_WIDTH = 10.0;
constexpr double PLACEHOLDER_HEIGHT = 30.0;
constexpr uint32_t TEST_SYMBOL_ID = 0x100000; // ids not above 0xFFFF are ignored by AppendSymbol
constexpr size_t RANGE_QUERY_SPAN = 10;

// The paragraph is laid out once with a fixed, always valid text, so every query below meets real
// lines and glyphs. Fuzz input drives the indices, coordinates and mutations instead.
std::unique_ptr<Typography> CreateTypography()
{
    TypographyStyle style;
    style.maxLines = TEST_MAX_LINES;
    style.textAlign = TextAlign::START;
    auto builder = TypographyCreate::Create(style, FontCollection::Create());
    if (builder == nullptr) {
        return nullptr;
    }
    TextStyle textStyle;
    textStyle.fontSize = TEST_FONT_SIZE;
    textStyle.fontFamilies = { "Roboto" };
    builder->PushStyle(textStyle);
    builder->AppendText(u"Hello World 测试文本 fuzz query");
    PlaceholderSpan placeholder;
    placeholder.width = PLACEHOLDER_WIDTH;
    placeholder.height = PLACEHOLDER_HEIGHT;
    placeholder.alignment = PlaceholderVerticalAlignment::ABOVE_BASELINE;
    placeholder.baseline = TextBaseline::ALPHABETIC;
    builder->AppendPlaceholder(placeholder);
    builder->AppendSymbol(TEST_SYMBOL_ID);
    builder->PopStyle();

    std::unique_ptr<Typography> typography = builder->CreateTypography();
    if (typography != nullptr) {
        typography->Layout(MAX_LAYOUT_WIDTH);
    }
    return typography;
}

void QueryRectsAndRanges(Typography& typography, FuzzedDataProvider& fdp)
{
    const size_t index = fdp.ConsumeIntegral<size_t>();
    const size_t indexEnd = index + RANGE_QUERY_SPAN;
    (void)typography.GetTextRectsByBoundary(index, indexEnd,
        static_cast<TextRectHeightStyle>(fdp.ConsumeIntegral<uint8_t>()),
        static_cast<TextRectWidthStyle>(fdp.ConsumeIntegral<uint8_t>()));
    (void)typography.GetTextRectsOfPlaceholders();
    (void)typography.GetGlyphIndexByCoordinate(fdp.ConsumeFloatingPoint<double>(), fdp.ConsumeFloatingPoint<double>());
    (void)typography.GetCharacterIndexByCoordinate(fdp.ConsumeFloatingPoint<double>(),
        fdp.ConsumeFloatingPoint<double>(), static_cast<TextEncoding>(fdp.ConsumeIntegral<uint8_t>()));
    (void)typography.GetWordBoundaryByIndex(index);
    (void)typography.GetActualTextRange(fdp.ConsumeIntegral<int>(), fdp.ConsumeBool());
    (void)typography.GetEllipsisTextRange();
    Boundary actualRange(0, 0);
    (void)typography.GetCharacterRangeForGlyphRange(
        index, indexEnd, &actualRange, static_cast<TextEncoding>(fdp.ConsumeIntegral<uint8_t>()));
    (void)typography.GetGlyphRangeForCharacterRange(
        index, indexEnd, &actualRange, static_cast<TextEncoding>(fdp.ConsumeIntegral<uint8_t>()));
    (void)typography.GetVisibleTextRanges();
#ifdef ENABLE_OHOS_ENHANCE
    (void)typography.GetTextPathsByIndex(index, indexEnd);
#endif
}

void QueryLineMetrics(Typography& typography, FuzzedDataProvider& fdp)
{
    (void)typography.GetLineHeight(fdp.ConsumeIntegral<int>());
    (void)typography.GetLineWidth(fdp.ConsumeIntegral<int>());
    LineMetrics lineMetrics;
    (void)typography.GetLineInfo(fdp.ConsumeIntegral<int>(), fdp.ConsumeBool(), fdp.ConsumeBool(), &lineMetrics);
    (void)typography.GetLineInfo(fdp.ConsumeIntegral<int>(), fdp.ConsumeBool(), fdp.ConsumeBool(), nullptr);
    (void)typography.GetLineMetrics();
    (void)typography.GetLineMetricsAt(fdp.ConsumeIntegral<int>(), &lineMetrics);
    (void)typography.GetLineMetricsAt(fdp.ConsumeIntegral<int>(), nullptr);
    size_t charNumber = 0;
    std::vector<Drawing::FontMetrics> fontMetrics;
    (void)typography.GetLineFontMetrics(fdp.ConsumeIntegral<size_t>(), charNumber, fontMetrics);
    (void)typography.MeasureText();
    (void)typography.GetFontMetrics(TextStyle());
    (void)typography.GetTextLines();
    (void)typography.GetTextBlobRecordInfo();
    (void)typography.GetLongestLineWithIndent();
    (void)typography.DetectIndents(fdp.ConsumeIntegral<size_t>());
}

void QueryState(Typography& typography, FuzzedDataProvider& fdp)
{
    (void)typography.GeneratePaintRegion(fdp.ConsumeFloatingPoint<double>(), fdp.ConsumeFloatingPoint<double>());
    (void)typography.GetProcessState();
    (void)typography.GetTextDisplayState();
    (void)typography.GetParagraphStyle();
    (void)typography.GetParagraph();
    (void)typography.GetDumpInfo();
    (void)typography.GetMaxWidth();
    (void)typography.GetHeight();
    (void)typography.GetActualWidth();
    (void)typography.GetMinIntrinsicWidth();
    (void)typography.GetMaxIntrinsicWidth();
    (void)typography.GetAlphabeticBaseline();
    (void)typography.GetIdeographicBaseline();
    (void)typography.GetGlyphsBoundsTop();
    (void)typography.GetGlyphsBoundsBottom();
    (void)typography.GetGlyphsBoundsLeft();
    (void)typography.GetGlyphsBoundsRight();
    (void)typography.GetLineCount();
    (void)typography.DidExceedMaxLines();
    (void)typography.GetUnresolvedGlyphsCount();
    (void)typography.IsLayoutDone();
    (void)typography.CanPaintAllText();
    (void)typography.GetTextEffectAssociation();
    (void)typography.HasSkipTextBlobDrawing();
    (void)typography.GetForceReuseRasterResult();
}

// Mutations run on a clone so the query phase above stays on a stable paragraph.
void MutateTypography(Typography& typography, FuzzedDataProvider& fdp)
{
    std::unique_ptr<Typography> clone = typography.CloneSelf();
    if (clone == nullptr) {
        return;
    }
    clone->UpdateFontSize(
        fdp.ConsumeIntegral<size_t>(), fdp.ConsumeIntegral<size_t>(), fdp.ConsumeFloatingPoint<float>());
    clone->UpdateColor(
        fdp.ConsumeIntegral<size_t>(), fdp.ConsumeIntegral<size_t>(), Drawing::Color(fdp.ConsumeIntegral<uint32_t>()));
    clone->UpdateAllTextStyles(TextStyle());
    clone->MarkDirty();
    clone->SetParagraghId(fdp.ConsumeIntegral<uint32_t>());
    std::function<bool(const std::shared_ptr<TextEngine::SymbolAnimationConfig>&)> animationFunc =
        [](const std::shared_ptr<TextEngine::SymbolAnimationConfig>&) { return false; };
    clone->SetAnimation(animationFunc);
    (void)clone->GetAnimation();
    clone->SetSkipTextBlobDrawing(fdp.ConsumeBool());
    clone->SetForceReuseRasterResult(fdp.ConsumeBool());
    clone->SetTextEffectAssociation(fdp.ConsumeBool());
    clone->SetIndents({ fdp.ConsumeFloatingPoint<float>(), fdp.ConsumeFloatingPoint<float>() });

    TypographyStyle relayoutStyle;
    std::vector<TextStyle> relayoutStyles = { TextStyle() };
    clone->Relayout(
        fdp.ConsumeFloatingPointInRange<double>(MIN_LAYOUT_WIDTH, MAX_LAYOUT_WIDTH), relayoutStyle, relayoutStyles);
    TextRectSize constraint;
    constraint.width = fdp.ConsumeFloatingPointInRange<double>(MIN_LAYOUT_WIDTH, MAX_LAYOUT_WIDTH);
    constraint.height = fdp.ConsumeFloatingPointInRange<double>(MIN_LAYOUT_WIDTH, MAX_LAYOUT_WIDTH);
    (void)clone->LayoutWithConstraints(constraint);
    clone->Layout(fdp.ConsumeFloatingPointInRange<double>(MIN_LAYOUT_WIDTH, MAX_LAYOUT_WIDTH));
    (void)clone->GetDumpInfo();
}

void TypographyQueryFuzzTest(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    std::unique_ptr<Typography> typography = CreateTypography();
    if (typography == nullptr) {
        return;
    }
    QueryRectsAndRanges(*typography, fdp);
    QueryLineMetrics(*typography, fdp);
    QueryState(*typography, fdp);
    MutateTypography(*typography, fdp);
}
} // namespace

void RunTypographyQueryFuzzTest(const uint8_t* data, size_t size)
{
    TypographyQueryFuzzTest(data, size);
}
} // namespace OHOS::Rosen

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    OHOS::Rosen::RunTypographyQueryFuzzTest(data, size);
    return 0;
}
