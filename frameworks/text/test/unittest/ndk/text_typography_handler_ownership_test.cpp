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

#include "drawing_font_collection.h"
#include "drawing_text_declaration.h"
#include "drawing_text_style.h"
#include "drawing_text_typography.h"

#include "gtest/gtest.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace {
constexpr double MAX_WIDTH = 800.0;
constexpr double SECOND_MAX_WIDTH = 400.0;
} // namespace

class NdkTypographyHandlerOwnershipTest : public testing::Test {
};

/*
 * @tc.name: ReuseStandaloneFontCollectionAfterHandlerDestroyed
 * @tc.desc: OH_Drawing_CreateTypographyHandler must borrow the caller owned font collection, so the
 *           collection stays usable after the handler is destroyed and can be released by the caller.
 * @tc.type: FUNC
 */
HWTEST_F(NdkTypographyHandlerOwnershipTest, ReuseStandaloneFontCollectionAfterHandlerDestroyed, TestSize.Level0)
{
    OH_Drawing_FontCollection* fontCollection = OH_Drawing_CreateFontCollection();
    ASSERT_NE(fontCollection, nullptr);
    OH_Drawing_TypographyStyle* typoStyle = OH_Drawing_CreateTypographyStyle();
    ASSERT_NE(typoStyle, nullptr);
    OH_Drawing_TextStyle* txtStyle = OH_Drawing_CreateTextStyle();
    ASSERT_NE(txtStyle, nullptr);

    OH_Drawing_TypographyCreate* handler = OH_Drawing_CreateTypographyHandler(typoStyle, fontCollection);
    ASSERT_NE(handler, nullptr);
    OH_Drawing_TypographyHandlerPushTextStyle(handler, txtStyle);
    OH_Drawing_TypographyHandlerAddText(handler, "OpenHarmony");
    OH_Drawing_Typography* typography = OH_Drawing_CreateTypography(handler);
    ASSERT_NE(typography, nullptr);
    OH_Drawing_TypographyLayout(typography, MAX_WIDTH);
    EXPECT_GT(OH_Drawing_TypographyGetLineCount(typography), 0);
    OH_Drawing_DestroyTypography(typography);
    OH_Drawing_DestroyTypographyHandler(handler);

    // The handler must not release the collection: this call would touch freed memory before the fix.
    OH_Drawing_DisableFontCollectionFallback(fontCollection);

    OH_Drawing_TypographyCreate* secondHandler = OH_Drawing_CreateTypographyHandler(typoStyle, fontCollection);
    ASSERT_NE(secondHandler, nullptr);
    OH_Drawing_TypographyHandlerAddText(secondHandler, "OpenHarmony");
    OH_Drawing_Typography* secondTypography = OH_Drawing_CreateTypography(secondHandler);
    ASSERT_NE(secondTypography, nullptr);
    OH_Drawing_TypographyLayout(secondTypography, SECOND_MAX_WIDTH);
    EXPECT_GT(OH_Drawing_TypographyGetLineCount(secondTypography), 0);
    OH_Drawing_DestroyTypography(secondTypography);
    OH_Drawing_DestroyTypographyHandler(secondHandler);

    OH_Drawing_DestroyFontCollection(fontCollection);
    OH_Drawing_DestroyTypographyStyle(typoStyle);
    OH_Drawing_DestroyTextStyle(txtStyle);
}

/*
 * @tc.name: SharedFontCollectionOwnershipKeptByCaller
 * @tc.desc: shared font collections stay owned by the caller as well.
 * @tc.type: FUNC
 */
HWTEST_F(NdkTypographyHandlerOwnershipTest, SharedFontCollectionOwnershipKeptByCaller, TestSize.Level0)
{
    OH_Drawing_FontCollection* fontCollection = OH_Drawing_CreateSharedFontCollection();
    ASSERT_NE(fontCollection, nullptr);
    OH_Drawing_TypographyStyle* typoStyle = OH_Drawing_CreateTypographyStyle();
    ASSERT_NE(typoStyle, nullptr);

    OH_Drawing_TypographyCreate* handler = OH_Drawing_CreateTypographyHandler(typoStyle, fontCollection);
    ASSERT_NE(handler, nullptr);
    OH_Drawing_TypographyHandlerAddText(handler, "OpenHarmony");
    OH_Drawing_Typography* typography = OH_Drawing_CreateTypography(handler);
    ASSERT_NE(typography, nullptr);
    OH_Drawing_TypographyLayout(typography, MAX_WIDTH);
    EXPECT_GT(OH_Drawing_TypographyGetLineCount(typography), 0);

    OH_Drawing_DestroyTypography(typography);
    OH_Drawing_DestroyTypographyHandler(handler);
    OH_Drawing_DestroyFontCollection(fontCollection);
    OH_Drawing_DestroyTypographyStyle(typoStyle);
}

/*
 * @tc.name: CreateTypographyHandlerWithNullArguments
 * @tc.desc: null style or null collection must be rejected with a null handler.
 * @tc.type: FUNC
 */
HWTEST_F(NdkTypographyHandlerOwnershipTest, CreateTypographyHandlerWithNullArguments, TestSize.Level0)
{
    OH_Drawing_TypographyStyle* typoStyle = OH_Drawing_CreateTypographyStyle();
    ASSERT_NE(typoStyle, nullptr);
    OH_Drawing_FontCollection* fontCollection = OH_Drawing_CreateFontCollection();
    ASSERT_NE(fontCollection, nullptr);

    EXPECT_EQ(OH_Drawing_CreateTypographyHandler(nullptr, fontCollection), nullptr);
    EXPECT_EQ(OH_Drawing_CreateTypographyHandler(typoStyle, nullptr), nullptr);
    EXPECT_EQ(OH_Drawing_CreateTypographyHandler(nullptr, nullptr), nullptr);

    OH_Drawing_DestroyFontCollection(fontCollection);
    OH_Drawing_DestroyTypographyStyle(typoStyle);
}
} // namespace OHOS
