/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <limits>

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-tag.h"

#include "modifier_ng/appearance/rs_color_picker_modifier.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::ModifierNG;

namespace OHOS::Rosen {
class RSColorPickerModifierNGTypeTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: RSColorPickerModifierTest
 * @tc.desc: Test Set/Get functions of RSColorPickerModifier
 * @tc.type: FUNC
 * @tc.require:issue#20633
 */
HWTEST_F(RSColorPickerModifierNGTypeTest, RSColorPickerModifierTest, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSColorPickerModifier>();

    EXPECT_EQ(modifier->GetType(), ModifierNG::RSModifierType::COLOR_PICKER);

    ColorPlaceholder placeholder = ColorPlaceholder::TEXT_CONTRAST;
    modifier->SetColorPickerPlaceholder(placeholder);
    EXPECT_EQ(modifier->GetColorPickerPlaceholder(), placeholder);

    ColorPickStrategyType strategy = ColorPickStrategyType::AVERAGE;
    modifier->SetColorPickerStrategy(strategy);
    EXPECT_EQ(modifier->GetColorPickerStrategy(), strategy);

    uint64_t interval = 1000;
    modifier->SetColorPickerInterval(1000);
    EXPECT_EQ(modifier->GetColorPickerInterval(), interval);
}

/**
 * @tc.name: ColorPickerIntervalClampsBeforeNarrowing
 * @tc.desc: Keep representable intervals and clamp larger values to INT_MAX
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerModifierNGTypeTest, ColorPickerIntervalClampsBeforeNarrowing, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSColorPickerModifier>();
    constexpr uint64_t limit = static_cast<uint64_t>(std::numeric_limits<int>::max());
    for (uint64_t interval : { limit - 1, limit, limit + 1, std::numeric_limits<uint64_t>::max() }) {
        modifier->SetColorPickerInterval(interval);
        EXPECT_EQ(modifier->GetColorPickerInterval(), interval > limit ? limit : interval);
    }
    modifier->SetColorPickerInterval(0);
    EXPECT_EQ(modifier->GetColorPickerInterval(), 0u);
}
} // namespace OHOS::Rosen