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

#include "gtest/gtest.h"
#include "impl/paragraph_impl.h"
#include "paint_record.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace SPText {
class ParagraphImplNullStateTest : public testing::Test {
};

/*
 * @tc.name: ParagraphImplNullParagraphAccessorsTest
 * @tc.desc: every accessor of a ParagraphImpl built without an inner skt::Paragraph must return a safe
 *           default instead of dereferencing the null pointer
 * @tc.type: FUNC
 */
HWTEST_F(ParagraphImplNullStateTest, ParagraphImplNullParagraphAccessorsTest, TestSize.Level0)
{
    auto paragraph = std::make_unique<ParagraphImpl>(std::unique_ptr<skt::Paragraph>(), std::vector<PaintRecord>());

    EXPECT_DOUBLE_EQ(paragraph->GetMaxWidth(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetHeight(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetLongestLineWithIndent(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetAlphabeticBaseline(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetIdeographicBaseline(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetGlyphsBoundsTop(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetGlyphsBoundsBottom(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetGlyphsBoundsLeft(), 0.0);
    EXPECT_DOUBLE_EQ(paragraph->GetGlyphsBoundsRight(), 0.0);
    EXPECT_FALSE(paragraph->DidExceedMaxLines());
    EXPECT_FALSE(paragraph->IsLayoutDone());
    EXPECT_TRUE(paragraph->GetRectsForPlaceholders().empty());
    EXPECT_TRUE(paragraph->GetLineMetrics().empty());
    EXPECT_TRUE(paragraph->GetDumpInfo().empty());

    // void entry points must return without touching the null paragraph
    paragraph->Layout(100.0); // 100.0 is the layout width
    paragraph->Paint(static_cast<SkCanvas*>(nullptr), 0.0, 0.0);
}

/*
 * @tc.name: ParagraphImplNullParagraphQueriesTest
 * @tc.desc: range and style queries of a ParagraphImpl built without an inner skt::Paragraph must
 *           fall back to empty results instead of dereferencing the null pointer
 * @tc.type: FUNC
 */
HWTEST_F(ParagraphImplNullStateTest, ParagraphImplNullParagraphQueriesTest, TestSize.Level0)
{
    auto paragraph = std::make_unique<ParagraphImpl>(std::unique_ptr<skt::Paragraph>(), std::vector<PaintRecord>());

    auto rects = paragraph->GetRectsForRange(0, 1, RectHeightStyle::TIGHT, RectWidthStyle::TIGHT);
    EXPECT_TRUE(rects.empty());
    auto glyphPosition = paragraph->GetGlyphPositionAtCoordinate(10.0, 10.0); // 10.0 are coordinates
    EXPECT_EQ(glyphPosition.position, 0u);
    auto wordBoundary = paragraph->GetWordBoundary(0); // 0 is a character offset
    EXPECT_EQ(wordBoundary.start, 0u);
    EXPECT_EQ(wordBoundary.end, 0u);
    auto ellipsisRange = paragraph->GetEllipsisTextRange();
    EXPECT_EQ(ellipsisRange.start, 0u);
    EXPECT_EQ(ellipsisRange.end, 0u);

    // Painting with a null canvas and reading style state must not touch the null paragraph either.
    paragraph->Paint(static_cast<Drawing::Canvas*>(nullptr), 0.0, 0.0);
    paragraph->Paint(static_cast<Drawing::Canvas*>(nullptr), static_cast<Drawing::Path*>(nullptr), 0.0, 0.0);
    EXPECT_EQ(paragraph->GetProcessState(), TextProcessState::INIT);
    (void)paragraph->GetParagraphStyle();
    (void)paragraph->GetTextDisplayState();
    (void)paragraph->MeasureText();
    (void)paragraph->GetTextPathsByIndex(0, 1); // 0 and 1 are character indices
    (void)paragraph->LayoutWithConstraints(TextRectSize());
}
} // namespace SPText
} // namespace Rosen
} // namespace OHOS
