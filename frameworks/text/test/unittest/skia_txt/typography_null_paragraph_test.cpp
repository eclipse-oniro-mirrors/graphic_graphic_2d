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

#include <memory>
#include <utility>

#include "gtest/gtest.h"
#include "line_typography.h"
#include "typography.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
namespace AdapterTxt {
class TypographyNullParagraphTest : public testing::Test {
};

/*
 * @tc.name: TypographyNullParagraphAccessorsTest
 * @tc.desc: accessors of an AdapterTxt::Typography built without an inner paragraph must return safe
 *           defaults instead of dereferencing the null pointer
 * @tc.type: FUNC
 */
HWTEST_F(TypographyNullParagraphTest, TypographyNullParagraphAccessorsTest, TestSize.Level0)
{
    auto typography = std::make_unique<Typography>(std::unique_ptr<SPText::Paragraph>());

    EXPECT_DOUBLE_EQ(typography->GetActualWidth(), 0.0);
    EXPECT_DOUBLE_EQ(typography->GetMaxIntrinsicWidth(), 0.0);
    EXPECT_DOUBLE_EQ(typography->GetAlphabeticBaseline(), 0.0);
    EXPECT_DOUBLE_EQ(typography->GetIdeographicBaseline(), 0.0);
    EXPECT_DOUBLE_EQ(typography->GetGlyphsBoundsBottom(), 0.0);
    EXPECT_DOUBLE_EQ(typography->GetGlyphsBoundsLeft(), 0.0);

    // void entry point and range/boundary results degrade to empty values
    typography->SetIndents({ 1.0f }); // 1.0f is a single indent value
    Boundary glyphRange = typography->GetGlyphRangeForCharacterRange(0, 1, nullptr); // 0 and 1 are character indices
    EXPECT_EQ(glyphRange.leftIndex, 0);
    EXPECT_EQ(glyphRange.rightIndex, 0);

    Boundary wordBoundary = typography->GetWordBoundaryByIndex(0);
    EXPECT_EQ(wordBoundary.leftIndex, 0);
    EXPECT_EQ(wordBoundary.rightIndex, 0);

    Boundary textRange = typography->GetActualTextRange(0, false);
    EXPECT_EQ(textRange.leftIndex, 0);
    EXPECT_EQ(textRange.rightIndex, 0);
}

/*
 * @tc.name: LineTypographyNullFetcherTest
 * @tc.desc: a LineTypography without a line fetcher must not dereference it
 * @tc.type: FUNC
 */
HWTEST_F(TypographyNullParagraphTest, LineTypographyNullFetcherTest, TestSize.Level0)
{
    // A named variable, not a temporary: LineTypography x(T()) would parse as a function declaration.
    std::unique_ptr<SPText::ParagraphLineFetcher> nullFetcher;
    LineTypography lineTypography(std::move(nullFetcher));
    EXPECT_EQ(lineTypography.GetLineBreak(0, 100.0), static_cast<size_t>(0)); // 100.0 is the layout width
}
} // namespace AdapterTxt
} // namespace Rosen
} // namespace OHOS
