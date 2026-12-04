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

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-tag.h"

#include "modifier_ng/rs_modifier_ng_type.h"
#include "pipeline/rs_canvas_render_node.h"
#include "property/rs_properties.h"
#include "modifier_ng/appearance/rs_color_picker_render_modifier.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::ModifierNG;
namespace OHOS::Rosen {
class RSColorPickerRenderModifierNGTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: RSColorPickerRenderModifierTest
 * @tc.desc: GetType & ResetProperties
 * @tc.type: FUNC
 */
HWTEST_F(RSColorPickerRenderModifierNGTest, RSColorPickerRenderModifierTest, TestSize.Level1)
{
    RSColorPickerRenderModifier modifier;
    RSProperties properties;
    EXPECT_EQ(modifier.GetType(), ModifierNG::RSModifierType::COLOR_PICKER);

    modifier.ResetProperties(properties);
    auto colorPicker = properties.GetColorPicker();
    EXPECT_TRUE(colorPicker);
    EXPECT_EQ(colorPicker->strategy, ColorPickStrategyType::NONE);
    EXPECT_EQ(colorPicker->interval, 180);
}
} // namespace OHOS::Rosen