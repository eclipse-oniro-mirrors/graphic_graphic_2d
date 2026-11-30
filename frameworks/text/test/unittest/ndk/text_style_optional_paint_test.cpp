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

#include "drawing_brush.h"
#include "drawing_pen.h"
#include "drawing_text_declaration.h"
#include "drawing_text_typography.h"

#include "gtest/gtest.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace {
constexpr uint32_t KEEP_COLOR = 0xFF112233;
constexpr uint32_t INITIAL_COLOR = 0xFF445566;
} // namespace

class NdkTextStyleOptionalPaintTest : public testing::Test {
};

/*
 * @tc.name: GetForegroundPaintWithoutSettingLeavesBrushUntouched
 * @tc.desc: reading an unset optional brush/pen must not dereference an empty optional and must not
 *           modify the caller provided object
 * @tc.type: FUNC
 */
HWTEST_F(NdkTextStyleOptionalPaintTest, GetForegroundPaintWithoutSettingLeavesBrushUntouched, TestSize.Level0)
{
    OH_Drawing_TextStyle* txtStyle = OH_Drawing_CreateTextStyle();
    ASSERT_NE(txtStyle, nullptr);

    OH_Drawing_Brush* brush = OH_Drawing_BrushCreate();
    ASSERT_NE(brush, nullptr);
    OH_Drawing_BrushSetColor(brush, KEEP_COLOR);
    OH_Drawing_TextStyleGetForegroundBrush(txtStyle, brush);
    EXPECT_EQ(OH_Drawing_BrushGetColor(brush), KEEP_COLOR);

    OH_Drawing_TextStyleGetBackgroundBrush(txtStyle, brush);
    EXPECT_EQ(OH_Drawing_BrushGetColor(brush), KEEP_COLOR);

    OH_Drawing_Pen* pen = OH_Drawing_PenCreate();
    ASSERT_NE(pen, nullptr);
    OH_Drawing_PenSetColor(pen, INITIAL_COLOR);
    OH_Drawing_TextStyleGetForegroundPen(txtStyle, pen);
    EXPECT_EQ(OH_Drawing_PenGetColor(pen), INITIAL_COLOR);

    OH_Drawing_TextStyleGetBackgroundPen(txtStyle, pen);
    EXPECT_EQ(OH_Drawing_PenGetColor(pen), INITIAL_COLOR);

    // null out parameters are rejected before any dereference
    OH_Drawing_TextStyleGetForegroundBrush(nullptr, brush);
    OH_Drawing_TextStyleGetForegroundBrush(txtStyle, nullptr);
    OH_Drawing_TextStyleGetForegroundPen(nullptr, pen);
    OH_Drawing_TextStyleGetForegroundPen(txtStyle, nullptr);
    OH_Drawing_TextStyleGetBackgroundBrush(nullptr, brush);
    OH_Drawing_TextStyleGetBackgroundBrush(txtStyle, nullptr);
    OH_Drawing_TextStyleGetBackgroundPen(nullptr, pen);
    OH_Drawing_TextStyleGetBackgroundPen(txtStyle, nullptr);

    OH_Drawing_BrushDestroy(brush);
    OH_Drawing_PenDestroy(pen);
    OH_Drawing_DestroyTextStyle(txtStyle);
}

/*
 * @tc.name: SetTextStyleLocaleWithNullLocaleIsIgnored
 * @tc.desc: a null locale must be ignored instead of being assigned to std::string
 * @tc.type: FUNC
 */
HWTEST_F(NdkTextStyleOptionalPaintTest, SetTextStyleLocaleWithNullLocaleIsIgnored, TestSize.Level0)
{
    OH_Drawing_TextStyle* txtStyle = OH_Drawing_CreateTextStyle();
    ASSERT_NE(txtStyle, nullptr);

    OH_Drawing_SetTextStyleLocale(txtStyle, "zh-Hans"); // valid locale is stored
    OH_Drawing_SetTextStyleLocale(txtStyle, nullptr);   // must be ignored, no crash
    OH_Drawing_SetTextStyleLocale(nullptr, "zh-Hans");  // null style is rejected

    // the style is still usable afterwards
    OH_Drawing_SetTextStyleFontSize(txtStyle, 20.0); // 20.0 is a font size in vp
    EXPECT_DOUBLE_EQ(OH_Drawing_TextStyleGetFontSize(txtStyle), 20.0);
    OH_Drawing_DestroyTextStyle(txtStyle);
}
} // namespace OHOS
