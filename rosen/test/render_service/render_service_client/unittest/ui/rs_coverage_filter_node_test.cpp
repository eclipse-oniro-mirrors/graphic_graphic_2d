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

#include <gtest/gtest.h>

#include "modifier_ng/appearance/rs_coverage_filter_modifier.h"
#include "ui/rs_canvas_node.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSCoverageFilterNodeTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: SetCoverageNGFilterCreatesModifierProperty
 * @tc.desc: A non-null coverage filter is stored on the coverage modifier.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterCreatesModifierProperty, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.f, 2.f, 3.f, 4.f), 1);
    ASSERT_NE(filter, nullptr);
    rsNode->SetCoverageNGFilter(filter);
    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), filter);
}

/**
 * @tc.name: SetCoverageNGFilterWithNullClearsProperty
 * @tc.desc: Setting a null coverage filter detaches the modifier property and allows reinstallation.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterWithNullClearsProperty, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.f, 1.f, 1.f, 1.f), 0);
    ASSERT_NE(filter, nullptr);
    rsNode->SetCoverageNGFilter(filter);
    rsNode->SetCoverageNGFilter(nullptr);
    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    EXPECT_FALSE(coverageModifier->HasProperty(ModifierNG::RSPropertyType::COVERAGE_NG_FILTER));
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), nullptr);

    // Repeating null on an already-detached modifier stays a safe no-op.
    rsNode->SetCoverageNGFilter(nullptr);
    EXPECT_FALSE(coverageModifier->HasProperty(ModifierNG::RSPropertyType::COVERAGE_NG_FILTER));
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), nullptr);

    // The modifier stays while the property is detached: the next filter can install a property again.
    auto reinstall = RSNGFilterHelper::CreateNGPixelStretchPercentFilter(Vector4f(2.f, 0.f, 0.f, 0.f), 0);
    ASSERT_NE(reinstall, nullptr);
    rsNode->SetCoverageNGFilter(reinstall);
    EXPECT_TRUE(coverageModifier->HasProperty(ModifierNG::RSPropertyType::COVERAGE_NG_FILTER));
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), reinstall);
}

/**
 * @tc.name: SetCoverageNGFilterWithNullOnFreshNodeSkipsModifierCreation
 * @tc.desc: Setting a null coverage filter on a fresh node does not create a coverage modifier.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterWithNullOnFreshNodeSkipsModifierCreation, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    rsNode->SetCoverageNGFilter(nullptr);
    EXPECT_EQ(rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type), nullptr);
}

/**
 * @tc.name: SetCoverageNGFilterReplacesOldFilter
 * @tc.desc: Setting a second coverage filter replaces the previous one.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterReplacesOldFilter, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto first = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(1.f, 1.f, 1.f, 1.f), 0);
    auto second = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(2.f, 2.f, 2.f, 2.f), 1);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    rsNode->SetCoverageNGFilter(first);
    rsNode->SetCoverageNGFilter(second);
    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    auto current = std::static_pointer_cast<RSNGPixelStretchFilter>(coverageModifier->GetCoverageNGFilter());
    ASSERT_NE(current, nullptr);
    EXPECT_FLOAT_EQ(current->Getter<PixelStretchLeftTag>()->Get(), 2.f);
    EXPECT_EQ(current->Getter<PixelStretchTileModeTag>()->Get(), 1);
}

/**
 * @tc.name: SetCoverageNGFilterUnitSwitchToZeroReplacesCopiedFilter
 * @tc.desc: Switching units replaces a copied pixel stretch even when the target distances are all zero.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterUnitSwitchToZeroReplacesCopiedFilter, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto pixelFilter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(4.f, 0.f, 0.f, 0.f), 0);
    auto zeroPercentFilter = RSNGFilterHelper::CreateNGPixelStretchPercentFilter(Vector4f(), 1);
    ASSERT_NE(pixelFilter, nullptr);
    ASSERT_NE(zeroPercentFilter, nullptr);
    auto copiedFilter = pixelFilter->CopyAsSingleEffect();
    ASSERT_NE(copiedFilter, nullptr);
    rsNode->SetCoverageNGFilter(copiedFilter);
    rsNode->SetCoverageNGFilter(zeroPercentFilter);

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    auto installed = coverageModifier->GetCoverageNGFilter();
    ASSERT_NE(installed, nullptr);
    ASSERT_EQ(installed->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
    auto current = std::static_pointer_cast<RSNGPixelStretchPercentFilter>(installed);
    EXPECT_EQ(current, zeroPercentFilter);
    EXPECT_EQ(current->Getter<PixelStretchPercentTileModeTag>()->Get(), 1);
    EXPECT_FLOAT_EQ(current->Getter<PixelStretchPercentLeftTag>()->Get(), 0.f);
}

/**
 * @tc.name: SetCoverageNGFilterSameUnitUpdatesInPlace
 * @tc.desc: A same-unit update keeps the installed filter object and only changes its distances.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterSameUnitUpdatesInPlace, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto first = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(4.f, 0.f, 0.f, 0.f), 0);
    auto second = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(8.f, 0.f, 0.f, 0.f), 0);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    rsNode->SetCoverageNGFilter(first);
    rsNode->SetCoverageNGFilter(second);

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    auto current = std::static_pointer_cast<RSNGPixelStretchFilter>(coverageModifier->GetCoverageNGFilter());
    ASSERT_NE(current, nullptr);
    // Same unit keeps the in-place update so the distances can still be animated.
    EXPECT_EQ(current, first);
    EXPECT_FLOAT_EQ(current->Getter<PixelStretchLeftTag>()->Get(), 8.f);
}

/**
 * @tc.name: SetCoverageNGFilterReplacesUnrelatedType
 * @tc.desc: Unrelated effect types replace one another.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterReplacesUnrelatedType, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto pixelFilter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(4.f, 0.f, 0.f, 0.f), 0);
    auto blurFilter = RSNGFilterHelper::CreateNGBlurFilter(6.f, 6.f);
    ASSERT_NE(pixelFilter, nullptr);
    ASSERT_NE(blurFilter, nullptr);
    rsNode->SetCoverageNGFilter(pixelFilter);
    rsNode->SetCoverageNGFilter(blurFilter);

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), blurFilter);

    // The installed filter is not pixel stretch, so the pixel stretch target is stored as is.
    auto percentFilter = RSNGFilterHelper::CreateNGPixelStretchPercentFilter(Vector4f(0.f, 0.1f, 0.f, 0.f), 0);
    ASSERT_NE(percentFilter, nullptr);
    rsNode->SetCoverageNGFilter(percentFilter);
    EXPECT_EQ(coverageModifier->GetCoverageNGFilter(), percentFilter);
}

/**
 * @tc.name: SetCoverageNGFilterKeepsPercentValues
 * @tc.desc: A percent stretch keeps its values, its tile mode and the percent unit.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterKeepsPercentValues, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filter = RSNGFilterHelper::CreateNGPixelStretchPercentFilter(Vector4f(0.1f, 0.2f, 0.3f, 0.4f), 2);
    ASSERT_NE(filter, nullptr);
    rsNode->SetCoverageNGFilter(filter);
    auto modifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(
        rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type));
    ASSERT_NE(modifier, nullptr);
    auto installed = modifier->GetCoverageNGFilter();
    ASSERT_NE(installed, nullptr);
    ASSERT_EQ(installed->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
    auto current = std::static_pointer_cast<RSNGPixelStretchPercentFilter>(installed);
    EXPECT_FLOAT_EQ(current->Getter<PixelStretchPercentTopTag>()->Get(), 0.2f);
    EXPECT_EQ(current->Getter<PixelStretchPercentTileModeTag>()->Get(), 2);
}

/**
 * @tc.name: SetCoverageNGFilterKeepsAbsoluteValues
 * @tc.desc: An absolute stretch keeps its values, its tile mode and the absolute unit.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterKeepsAbsoluteValues, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filter = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(12.f, 0.f, 0.f, 0.f), 1);
    ASSERT_NE(filter, nullptr);
    rsNode->SetCoverageNGFilter(filter);
    auto modifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(
        rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type));
    ASSERT_NE(modifier, nullptr);
    auto current = std::static_pointer_cast<RSNGPixelStretchFilter>(modifier->GetCoverageNGFilter());
    ASSERT_NE(current, nullptr);
    EXPECT_EQ(current->GetType(), RSNGEffectType::PIXEL_STRETCH);
    EXPECT_FLOAT_EQ(current->Getter<PixelStretchLeftTag>()->Get(), 12.f);
    EXPECT_EQ(current->Getter<PixelStretchTileModeTag>()->Get(), 1);
}

/**
 * @tc.name: SetCoverageNGFilterSwitchesBetweenUnits
 * @tc.desc: Percent and absolute filters replace each other and carry their own values.
 * @tc.type: FUNC
 */
HWTEST_F(RSCoverageFilterNodeTest, SetCoverageNGFilterSwitchesBetweenUnits, TestSize.Level1)
{
    auto node = RSCanvasNode::Create();
    constexpr float percent = 0.1f;
    constexpr float pixels = 8.f;
    auto absolute = RSNGFilterHelper::CreateNGPixelStretchFilter(Vector4f(0.f, 0.f, 0.f, pixels), 0);
    auto relative = RSNGFilterHelper::CreateNGPixelStretchPercentFilter(Vector4f(0.f, 0.f, 0.f, percent), 0);
    ASSERT_NE(absolute, nullptr);
    ASSERT_NE(relative, nullptr);
    node->SetCoverageNGFilter(absolute);
    auto modifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(
        node->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type));
    ASSERT_NE(modifier, nullptr);

    node->SetCoverageNGFilter(relative);
    auto installed = modifier->GetCoverageNGFilter();
    ASSERT_EQ(installed, relative);
    ASSERT_EQ(installed->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
    EXPECT_EQ(installed->GetRenderEffect()->GetNext(), nullptr);
    EXPECT_FLOAT_EQ(std::static_pointer_cast<RSNGPixelStretchPercentFilter>(installed)
        ->Getter<PixelStretchPercentBottomTag>()->Get(), percent);

    node->SetCoverageNGFilter(absolute);
    installed = modifier->GetCoverageNGFilter();
    ASSERT_EQ(installed, absolute);
    ASSERT_EQ(installed->GetType(), RSNGEffectType::PIXEL_STRETCH);
    EXPECT_EQ(installed->GetRenderEffect()->GetNext(), nullptr);
    EXPECT_FLOAT_EQ(std::static_pointer_cast<RSNGPixelStretchFilter>(installed)
        ->Getter<PixelStretchBottomTag>()->Get(), pixels);
}

} // namespace OHOS::Rosen
