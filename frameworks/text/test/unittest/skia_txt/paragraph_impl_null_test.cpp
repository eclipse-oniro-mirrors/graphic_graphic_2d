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
} // namespace SPText
} // namespace Rosen
} // namespace OHOS
