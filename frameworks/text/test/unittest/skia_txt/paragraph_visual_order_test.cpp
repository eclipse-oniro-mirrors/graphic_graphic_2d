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

#include <cstddef>
#include <string>
#include <vector>

#include "font_collection.h"
#include "gtest/gtest.h"
#include "modules/skparagraph/src/ParagraphImpl.h"
#include "ohos/init_data.h"
#include "paragraph_builder.h"
#include "paragraph_impl.h"
#include "paragraph_style.h"
#include "placeholder_run.h"
#include "text_line_base.h"
#include "text_style.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen;
using namespace OHOS::Rosen::Drawing;
using namespace OHOS::Rosen::SPText;

namespace txt {
namespace skt = skia::textlayout;
namespace {
// Narrow enough that the corpus text wraps into many lines, which forces a
// lot of per-line run splitting under a non-baseline vertical alignment.
constexpr double K_TINY_LAYOUT_WIDTH = 24.0;
constexpr double K_NARROW_LAYOUT_WIDTH = 160.0;
// Comfortably fits the whole corpus text on one line.
constexpr double K_FULL_LAYOUT_WIDTH = 700.0;
constexpr size_t K_MAX_LINES_SINGLE = 1;
// 3 just for test: maxLines exercised together with the tail/head ellipsis.
constexpr size_t K_MAX_LINES_MULTI = 3;
// 22.0 just for test: font size forced by UpdateFontSize.
constexpr float K_UPDATED_FONT_SIZE = 22.0f;
// 80.0 just for test: target width of CreateTruncatedLine.
constexpr double K_TRUNCATED_LINE_WIDTH = 80.0;
constexpr double K_PLACEHOLDER_WIDTH = 24.0;
constexpr double K_PLACEHOLDER_HEIGHT = 24.0;

struct CorpusSegment {
    std::u16string text;
    double fontSize;
};

struct CorpusCase {
    const char* name;
    std::vector<CorpusSegment> segments;
    bool withPlaceholder;
};

skt::ParagraphImpl* GetSkiaParagraph(const std::shared_ptr<Paragraph>& paragraph)
{
    return static_cast<skt::ParagraphImpl*>(static_cast<ParagraphImpl*>(paragraph.get())->paragraph_.get());
}

// The invariant the reported crash family violated: every run index recorded
// on a line (visual order) or on a cluster must address an existing run of the
// paragraph. A stale index left behind by a failed refreshLineRuns() after
// splitRuns() used to trap in refreshLineRuns()/ParagraphImpl::run() and in
// TextLine::isSimpleTextBlobCase(), and could silently paint glyphs of
// unrelated runs.
void CheckRunReferences(skt::ParagraphImpl* impl, const std::string& step)
{
    const size_t runCount = impl->runs().size();
    auto clusters = impl->clusters();
    // buildClusters() always appends an end-of-text sentinel cluster whose
    // runIndex() is EMPTY_RUN; it is not a shaped cluster and must not be
    // validated against the runs array.
    const size_t realClusterCount = clusters.empty() ? 0 : clusters.size() - 1;
    for (size_t i = 0; i < realClusterCount; ++i) {
        EXPECT_LT(clusters[i].runIndex(), runCount) << "stale cluster run index after " << step
                                                    << ": cluster " << i << " run " << clusters[i].runIndex()
                                                    << " >= runs().size() " << runCount;
    }
    if (!clusters.empty()) {
        EXPECT_EQ(clusters.back().runIndex(), skt::EMPTY_RUN)
            << "unexpected run index on end-of-text sentinel after " << step;
    }
    for (auto& line : impl->lines()) {
        auto order = line.getLineAllRuns();
        for (int i = 0; i < order.size(); ++i) {
            EXPECT_LT(order[i], runCount) << "stale visual order after " << step << ": line run index "
                                          << order[i] << " >= runs().size() " << runCount;
        }
    }
}

std::shared_ptr<Paragraph> BuildCorpusParagraph(TextVerticalAlign mode, SPText::EllipsisModal modal, size_t maxLines,
    const CorpusCase& corpus, const std::shared_ptr<FontCollection>& fontCollection)
{
    ParagraphStyle paragraphStyle;
    paragraphStyle.verticalAlignment = mode;
    paragraphStyle.maxLines = maxLines;
    paragraphStyle.ellipsis = u"...";
    paragraphStyle.ellipsisModal = modal;
    auto builder = ParagraphBuilder::Create(paragraphStyle, fontCollection);
    if (builder == nullptr) {
        return nullptr;
    }
    size_t index = 0;
    for (const auto& segment : corpus.segments) {
        SPText::TextStyle style;
        style.color = (index % 2 == 0) ? SK_ColorBLACK : SK_ColorRED; // 2 Use different color by index parity
        style.fontSize = segment.fontSize;
        builder->PushStyle(style);
        builder->AddText(segment.text);
        builder->Pop();
        // Placeholders create runs without shaped glyphs and are a separate
        // trigger for the run re-indexing paths around splitRuns().
        if (corpus.withPlaceholder && index == 1) {
            PlaceholderRun placeholder(K_PLACEHOLDER_WIDTH, K_PLACEHOLDER_HEIGHT,
                PlaceholderAlignment::MIDDLE, SPText::TextBaseline::ALPHABETIC, 0.0);
            builder->AddPlaceholder(placeholder);
        }
        ++index;
    }
    return builder->Build();
}

size_t GetCorpusTextLength(const CorpusCase& corpus)
{
    size_t length = corpus.withPlaceholder ? 1 : 0; // one U+FFFC per placeholder
    for (const auto& segment : corpus.segments) {
        length += segment.text.size();
    }
    return length;
}

void ExerciseTextLineApi(const std::shared_ptr<Paragraph>& paragraph, const std::string& step)
{
    std::vector<std::shared_ptr<SPText::TextLineBase>> lines = paragraph->GetTextLines();
    if (lines.empty()) {
        return;
    }
    const SPText::EllipsisModal modes[] = { SPText::EllipsisModal::TAIL, SPText::EllipsisModal::HEAD,
        SPText::EllipsisModal::MIDDLE, SPText::EllipsisModal::MULTILINE_HEAD };
    for (auto modal : modes) {
        auto truncated = lines.front()->CreateTruncatedLine(K_TRUNCATED_LINE_WIDTH, modal, "...");
        if (truncated == nullptr) {
            continue;
        }
        double ascent = 0.0;
        double descent = 0.0;
        double leading = 0.0;
        (void)truncated->GetGlyphCount();
        (void)truncated->GetTextRange();
        (void)truncated->GetImageBounds();
        (void)truncated->GetTypographicBounds(&ascent, &descent, &leading);
        (void)truncated->GetGlyphRuns();
        EXPECT_NE(truncated->GetTextRange().start, static_cast<size_t>(-1)) << step;
    }
}

// Drive every public consumer that walks a line's visual order: painting,
// paint-region estimation (the original crash entry), range queries and the
// truncated-line clone path. A stale run index traps here before the fix.
void ExerciseParagraph(const std::shared_ptr<Paragraph>& paragraph, skt::ParagraphImpl* impl, size_t totalLen,
    const std::string& step)
{
    CheckRunReferences(impl, step);
    Drawing::RectI region = paragraph->GeneratePaintRegion(0.0, 0.0);
    EXPECT_GE(region.GetWidth(), 0) << step;
    EXPECT_GE(region.GetHeight(), 0) << step;
    SkCanvas canvas;
    paragraph->Paint(&canvas, 0.0, 0.0);
    auto boxes = paragraph->GetRectsForRange(0, totalLen, RectHeightStyle::TIGHT, RectWidthStyle::TIGHT);
    EXPECT_FALSE(boxes.empty()) << step;
    (void)paragraph->GetRectsForPlaceholders();
    (void)paragraph->GetVisibleTextRanges();
    (void)paragraph->GetEllipsisTextRange();
    ExerciseTextLineApi(paragraph, step);
}

// One paragraph driven through the full layout / relayout / mutation sequence.
void RunCorpusCase(const CorpusCase& corpus, TextVerticalAlign mode, SPText::EllipsisModal modal, size_t maxLines,
    double width, const std::shared_ptr<FontCollection>& fontCollection)
{
    const std::string step = std::string(corpus.name) + " mode=" + std::to_string(static_cast<int>(mode)) +
        " modal=" + std::to_string(static_cast<int>(modal)) + " maxLines=" + std::to_string(maxLines) +
        " width=" + std::to_string(static_cast<int>(width));
    auto paragraph = BuildCorpusParagraph(mode, modal, maxLines, corpus, fontCollection);
    ASSERT_NE(paragraph, nullptr) << step;
    const size_t totalLen = GetCorpusTextLength(corpus);

    paragraph->Layout(width);
    skt::ParagraphImpl* impl = GetSkiaParagraph(paragraph);
    ASSERT_NE(impl, nullptr) << step;
    ExerciseParagraph(paragraph, impl, totalLen, step + " first layout");

    // Same width again (cached/no-op relayout path).
    paragraph->Layout(width);
    ExerciseParagraph(paragraph, impl, totalLen, step + " relayout same width");

    // Width changes re-break and re-split the runs.
    paragraph->Layout(K_FULL_LAYOUT_WIDTH);
    ExerciseParagraph(paragraph, impl, totalLen, step + " wider layout");
    paragraph->Layout(width);
    ExerciseParagraph(paragraph, impl, totalLen, step + " back to narrow");

    // Font size change re-shapes from scratch and re-runs vertical splitting.
    paragraph->UpdateFontSize(0, totalLen, K_UPDATED_FONT_SIZE);
    paragraph->Layout(width);
    ExerciseParagraph(paragraph, impl, totalLen, step + " updateFontSize");
}

std::vector<CorpusCase> BuildCorpora()
{
    std::vector<CorpusCase> corpora;
    // Combining marks: the style boundary sits inside a grapheme cluster and a
    // segment starts with standalone marks, which is where split runs and
    // cluster indexes stop lining up.
    corpora.push_back({ "combining marks", { { u"ae\u0301be\u0301ce\u0301de\u0301", 14.0 },
        { u"\u0301\u0302 fe\u0301 ge\u0301 hi\u0301", 18.0 } }, false });
    // ZWJ emoji, variation selectors and surrogate pairs split across styles.
    corpora.push_back({ "emoji zwj surrogate", { { u"\U0001F468\u200D", 14.0 },
        { u"\U0001F469\u200D\U0001F467 \u2764\uFE0F \U0001F1E8\U0001F1F3 \U0001F44D\U0001F3FD", 18.0 } },
        false });
    // Mixed Bidi: Arabic/Hebrew RTL with LTR digits and punctuation.
    corpora.push_back({ "bidi rtl ltr", { { u"\u0645\u0631\u062D\u0628\u0627 \u0628\u0627\u0644\u0639\u0627"
        u"\u0644\u0645 ", 14.0 }, { u"12345 \u05E9\u05DC\u05D5\u05DD \u05E2\u05D5\u05DC\u05DD ", 18.0 },
        { u"\u0645\u0631\u062D\u0628\u0627 67890 (test)", 14.0 } }, false });
    // CJK line breaking and punctuation.
    corpora.push_back({ "cjk punctuation", { { u"中文字符测试，标点符号。日本語のテキスト。", 14.0 },
        { u"한국어 텍스트와 English mixed 12345.", 18.0 } }, false });
    // Hard break, zero-width space and a placeholder crossing line breaks.
    corpora.push_back({ "hard break zero width placeholder", { { u"line one\u200Bwith zero width\nafter hard break ",
        14.0 }, { u"tail segment with more words", 18.0 } }, true });
    return corpora;
}

void RunCorpusForMode(const CorpusCase& corpus, TextVerticalAlign mode,
    const std::shared_ptr<FontCollection>& fontCollection)
{
    struct EllipsisConfig {
        SPText::EllipsisModal modal;
        size_t maxLines;
    };
    const EllipsisConfig configs[] = { { SPText::EllipsisModal::TAIL, K_MAX_LINES_SINGLE },
        { SPText::EllipsisModal::HEAD, K_MAX_LINES_SINGLE },
        { SPText::EllipsisModal::MIDDLE, K_MAX_LINES_SINGLE },
        { SPText::EllipsisModal::TAIL, K_MAX_LINES_MULTI },
        { SPText::EllipsisModal::MULTILINE_HEAD, K_MAX_LINES_MULTI }
    };
    const double widths[] = { K_TINY_LAYOUT_WIDTH, K_NARROW_LAYOUT_WIDTH };
    for (const auto& config : configs) {
        for (double width : widths) {
            RunCorpusCase(corpus, mode, config.modal, config.maxLines, width, fontCollection);
        }
    }
}
} // namespace

class ParagraphVisualOrderTest : public testing::Test {
public:
    void SetUp() override;
};

void ParagraphVisualOrderTest::SetUp()
{
    SetHwIcuDirectory();
}

/*
 * @tc.name: ParagraphVerticalAlignVisualOrderCorpus
 * @tc.desc: real-scenario corpus for the stale visual order crash family,
 *           driven entirely through the public adapter API; after every step
 *           the visual order invariant holds and painting/queries survive
 * @tc.type: FUNC
 */
HWTEST_F(ParagraphVisualOrderTest, ParagraphVerticalAlignVisualOrderCorpus, TestSize.Level0)
{
    // One collection per test keeps the paragraph cache shared between the
    // paragraphs of the same corpus, so the cache restore path is exercised too.
    auto fontCollection = std::make_shared<FontCollection>();
    fontCollection->SetupDefaultFontManager();
    const std::vector<CorpusCase> corpora = BuildCorpora();
    const TextVerticalAlign modes[] = { TextVerticalAlign::BOTTOM, TextVerticalAlign::CENTER,
        TextVerticalAlign::TOP };
    for (const auto& corpus : corpora) {
        for (auto mode : modes) {
            RunCorpusForMode(corpus, mode, fontCollection);
        }
        // Baseline control: same text without vertical splitting, driving the
        // paragraph-cache restore path that clones line visual orders.
        RunCorpusCase(corpus, TextVerticalAlign::BASELINE, SPText::EllipsisModal::TAIL, K_MAX_LINES_MULTI,
            K_NARROW_LAYOUT_WIDTH, fontCollection);
        RunCorpusCase(corpus, TextVerticalAlign::BASELINE, SPText::EllipsisModal::MULTILINE_HEAD, K_MAX_LINES_MULTI,
            K_NARROW_LAYOUT_WIDTH, fontCollection);
    }
}
} // namespace txt
