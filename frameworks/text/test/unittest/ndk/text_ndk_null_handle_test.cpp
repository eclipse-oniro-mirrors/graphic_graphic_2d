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

#include "drawing_register_font.h"
#include "drawing_text_font_descriptor.h"
#include "drawing_text_typography.h"

#include "gtest/gtest.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
class NdkNullHandleTest : public testing::Test {
};

/*
 * @tc.name: TextShadowNullHandlesTest
 * @tc.desc: the text shadow entry points must tolerate null handles and report empty results
 * @tc.type: FUNC
 */
HWTEST_F(NdkNullHandleTest, TextShadowNullHandlesTest, TestSize.Level0)
{
    OH_Drawing_DestroyTextShadow(nullptr);
    OH_Drawing_DestroyTextShadows(nullptr);
    OH_Drawing_SetTextShadow(nullptr, 0, nullptr, 0);
    OH_Drawing_TextStyleAddShadow(nullptr, nullptr);
    OH_Drawing_TextStyleClearShadows(nullptr);

    EXPECT_EQ(OH_Drawing_TextStyleGetShadowCount(nullptr), 0);
    EXPECT_EQ(OH_Drawing_TextStyleGetShadows(nullptr), nullptr);
    EXPECT_EQ(OH_Drawing_TextStyleGetShadowWithIndex(nullptr, 0), nullptr);

    OH_Drawing_TextStyle* style = OH_Drawing_CreateTextStyle();
    ASSERT_NE(style, nullptr);
    // A negative index and an empty shadow list both answer with a null handle.
    EXPECT_EQ(OH_Drawing_TextStyleGetShadowWithIndex(style, -1), nullptr);
    EXPECT_EQ(OH_Drawing_TextStyleGetShadowCount(style), 0);
    OH_Drawing_DestroyTextStyle(style);
}

/*
 * @tc.name: TypographyStyleNullHandlesTest
 * @tc.desc: typography style setters and the strut style comparison must tolerate null handles
 * @tc.type: FUNC
 */
HWTEST_F(NdkNullHandleTest, TypographyStyleNullHandlesTest, TestSize.Level0)
{
    OH_Drawing_SetTypographyTextFontFamily(nullptr, "openharmony");
    OH_Drawing_SetTypographyTextLocale(nullptr, "zh-Hans");
    OH_Drawing_SetTextStyleLocale(nullptr, "zh-Hans");
    OH_Drawing_SetTextStyleEllipsis(nullptr, "...");
    EXPECT_FALSE(OH_Drawing_TypographyStyleStrutStyleEquals(nullptr, nullptr));
}

/*
 * @tc.name: FontDescriptorAndRegisterNullHandlesTest
 * @tc.desc: destroying a null descriptor array and registering into a null collection are both safe
 * @tc.type: FUNC
 */
HWTEST_F(NdkNullHandleTest, FontDescriptorAndRegisterNullHandlesTest, TestSize.Level0)
{
    OH_Drawing_DestroyFontDescriptors(nullptr, 0);
    // A null collection must be reported as an error code instead of being dereferenced. The path is
    // deliberately not an existing system font so the check does not depend on the product image.
    EXPECT_NE(OH_Drawing_RegisterFont(nullptr, "family", "not_exist.ttf"), 0);
}
} // namespace OHOS
