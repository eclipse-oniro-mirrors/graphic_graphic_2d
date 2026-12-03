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

#include "modifier_ng/appearance/rs_coverage_filter_modifier.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen::ModifierNG;

namespace OHOS::Rosen {
class RSCoverageFilterModifierTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: CoverageFilterModifierGetType
 * @tc.desc: The modifier reports the coverage filter type.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierGetType, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    ASSERT_NE(modifier, nullptr);
    EXPECT_EQ(modifier->GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
    // A fresh modifier has no filter, and the type stays stable.
    EXPECT_EQ(modifier->GetCoverageNGFilter(), nullptr);
    EXPECT_EQ(modifier->GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);

    // Setting a filter does not change the modifier type.
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.f, 1.f, 1.f, 1.f), 0);
    ASSERT_NE(filter, nullptr);
    modifier->SetCoverageNGFilter(filter);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), filter);
    EXPECT_EQ(modifier->GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
}

/**
 * @tc.name: CoverageFilterModifierSetAndGetFilter
 * @tc.desc: SetCoverageNGFilter stores the filter and GetCoverageNGFilter returns it.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierSetAndGetFilter, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    EXPECT_EQ(modifier->GetCoverageNGFilter(), nullptr);

    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.0f, 2.0f, 3.0f, 4.0f), 1);
    ASSERT_NE(filter, nullptr);
    modifier->SetCoverageNGFilter(filter);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), filter);
}

/**
 * @tc.name: CoverageFilterModifierSetNull
 * @tc.desc: SetCoverageNGFilter with nullptr clears the stored filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierSetNull, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.0f, 1.0f, 1.0f, 1.0f), 0);
    ASSERT_NE(filter, nullptr);
    modifier->SetCoverageNGFilter(filter);
    modifier->SetCoverageNGFilter(nullptr);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), nullptr);
}

/**
 * @tc.name: CoverageFilterModifierReplaceFilter
 * @tc.desc: SetCoverageNGFilter replaces the previous filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierReplaceFilter, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    auto first = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.0f, 1.0f, 1.0f, 1.0f), 0);
    auto second = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(2.0f, 2.0f, 2.0f, 2.0f), 1);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    modifier->SetCoverageNGFilter(first);
    modifier->SetCoverageNGFilter(second);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), second);
}

/**
 * @tc.name: CoverageFilterModifierAcceptsNonPixelStretchFilter
 * @tc.desc: The coverage slot accepts any NG filter, not only pixel stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierAcceptsNonPixelStretchFilter, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    auto blurFilter = RSNGFilterHelper::CreateNGBlurFilter(10.f, 10.f);
    ASSERT_NE(blurFilter, nullptr);
    modifier->SetCoverageNGFilter(blurFilter);
    ASSERT_NE(modifier->GetCoverageNGFilter(), nullptr);
    EXPECT_EQ(modifier->GetCoverageNGFilter()->GetType(), RSNGEffectType::BLUR);
}

/**
 * @tc.name: CoverageFilterModifierMarkNodeDirtyWithoutNode
 * @tc.desc: MarkNodeDirty is safe when the modifier is not attached to a node.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterModifierTest, CoverageFilterModifierMarkNodeDirtyWithoutNode, TestSize.Level1)
{
    auto modifier = std::make_shared<ModifierNG::RSCoverageFilterModifier>();
    ASSERT_NE(modifier, nullptr);
    EXPECT_EQ(modifier->GetType(), ModifierNG::RSModifierType::COVERAGE_FILTER);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), nullptr);

    // Detached modifier: MarkNodeDirty must be a safe no-op.
    modifier->MarkNodeDirty();
    EXPECT_EQ(modifier->GetCoverageNGFilter(), nullptr);

    // The modifier stays usable after the no-op call.
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.f, 1.f, 1.f, 1.f), 0);
    ASSERT_NE(filter, nullptr);
    modifier->SetCoverageNGFilter(filter);
    EXPECT_EQ(modifier->GetCoverageNGFilter(), filter);
}
} // namespace OHOS::Rosen
