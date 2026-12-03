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

#include <memory>

#include "gtest/gtest.h"
#include "gtest/hwext/gtest-tag.h"

#include "effect/rs_render_filter_base.h"
#include "modifier_ng/appearance/rs_coverage_filter_render_modifier.h"
#include "property/rs_properties.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::ModifierNG;
namespace OHOS::Rosen {
class RSCoverageFilterRenderModifierTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: CoverageFilterRenderModifierGetType
 * @tc.desc: The render modifier reports the coverage filter type.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterRenderModifierTest, CoverageFilterRenderModifierGetType, TestSize.Level1)
{
    ModifierNG::RSCoverageFilterRenderModifier modifier;
    EXPECT_EQ(modifier.GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
    // The type is stable after a reset and differs from the adjacent material modifier.
    RSProperties props;
    modifier.ResetProperties(props);
    EXPECT_EQ(modifier.GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
    EXPECT_EQ(modifier.GetType(), ModifierNG::RSCoverageFilterRenderModifier::Type);
    EXPECT_NE(modifier.GetType(), ModifierNG::RSModifierType::MATERIAL_FILTER);

    // A second instance reports the same type.
    ModifierNG::RSCoverageFilterRenderModifier another;
    EXPECT_EQ(another.GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
}

/**
 * @tc.name: CoverageFilterRenderModifierResetProperties
 * @tc.desc: ResetProperties clears the coverage filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterRenderModifierTest, CoverageFilterRenderModifierResetProperties, TestSize.Level1)
{
    ModifierNG::RSCoverageFilterRenderModifier modifier;
    RSProperties props;
    props.SetCoverageNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    EXPECT_NE(props.GetCoverageNGFilter(), nullptr);
    modifier.ResetProperties(props);
    EXPECT_EQ(props.GetCoverageNGFilter(), nullptr);
}

/**
 * @tc.name: CoverageFilterRenderModifierResetWithoutFilter
 * @tc.desc: ResetProperties is safe when no coverage filter was set.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterRenderModifierTest, CoverageFilterRenderModifierResetWithoutFilter, TestSize.Level1)
{
    ModifierNG::RSCoverageFilterRenderModifier modifier;
    RSProperties props;
    modifier.ResetProperties(props);
    EXPECT_EQ(props.GetCoverageNGFilter(), nullptr);
}
} // namespace OHOS::Rosen
