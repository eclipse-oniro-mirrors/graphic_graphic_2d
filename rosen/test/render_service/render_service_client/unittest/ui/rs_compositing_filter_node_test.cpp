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

#include "gtest/gtest.h"

#include "modifier_ng/appearance/rs_compositing_filter_modifier.h"
#include "modifier_ng/appearance/rs_coverage_filter_modifier.h"
#include "ui/rs_canvas_node.h"
#include "ui_effect/filter/include/filter.h"
#include "ui_effect/filter/include/filter_blur_para.h"
#include "ui_effect/filter/include/filter_dispersion_para.h"
#include "ui_effect/filter/include/filter_edge_light_para.h"
#include "ui_effect/filter/include/filter_pixel_stretch_para.h"
#include "ui_effect/filter/include/filter_radius_gradient_blur_para.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSCompositingFilterNodeTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override {}
};

/**
 * @tc.name: SetUICompositingFilterCreatesNGFilter
 * @tc.desc: A whitelisted FilterPara is converted into the compositing NG filter chain.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterCreatesNGFilter, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(std::make_shared<EdgeLightPara>());
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    auto ngFilter = compositingModifier->GetNGFilterBase();
    ASSERT_NE(ngFilter, nullptr);
    EXPECT_EQ(ngFilter->GetType(), RSNGEffectType::EDGE_LIGHT);
    EXPECT_EQ(ngFilter->GetEffectCount(), 1);
}

/**
 * @tc.name: SetUICompositingFilterChainsNGEffects
 * @tc.desc: Multiple whitelisted FilterParas are chained in the compositing NG filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterChainsNGEffects, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(std::make_shared<EdgeLightPara>());
    filterObj->AddPara(std::make_shared<DispersionPara>());
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    auto ngFilter = compositingModifier->GetNGFilterBase();
    ASSERT_NE(ngFilter, nullptr);
    EXPECT_EQ(ngFilter->GetType(), RSNGEffectType::EDGE_LIGHT);
    EXPECT_EQ(ngFilter->GetEffectCount(), 2);
}

/**
 * @tc.name: SetUICompositingFilterKeepsLegacyBlur
 * @tc.desc: BLUR is not converted to NG and still sets the compositing blur radius.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterKeepsLegacyBlur, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto blurPara = std::make_shared<FilterBlurPara>();
    blurPara->SetRadius(12.f);
    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(blurPara);
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    EXPECT_FLOAT_EQ(compositingModifier->GetForegroundBlurRadiusX(), 12.f);
    EXPECT_FLOAT_EQ(compositingModifier->GetForegroundBlurRadiusY(), 12.f);
    EXPECT_EQ(compositingModifier->GetNGFilterBase(), nullptr);
}

/**
 * @tc.name: SetUICompositingFilterRoutesPixelStretchToCoverage
 * @tc.desc: PIXEL_STRETCH stays on the coverage slot so its draw region can expand outwards.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterRoutesPixelStretchToCoverage, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto pixelStretchPara = std::make_shared<PixelStretchPara>();
    pixelStretchPara->SetStretchPercent(Vector4f(0.0f, 0.25f, 0.75f, 1.0f));
    pixelStretchPara->SetTileMode(Drawing::TileMode::CLAMP);
    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(pixelStretchPara);
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    auto ngFilter = coverageModifier->GetCoverageNGFilter();
    ASSERT_NE(ngFilter, nullptr);
    EXPECT_EQ(ngFilter->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
    EXPECT_EQ(ngFilter->GetEffectCount(), 1);
    EXPECT_EQ(rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type), nullptr);
}

/**
 * @tc.name: ZeroPixelStretchKeepsCoverageFilter
 * @tc.desc: A zero stretch keeps the NG object so its bands can animate to zero, but the values are all zero.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, ZeroPixelStretchKeepsCoverageFilter, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto validPara = std::make_shared<PixelStretchPara>();
    validPara->SetStretchPercent(Vector4f(0.1f, 0.1f, 0.1f, 0.1f));
    auto validFilter = std::make_unique<Filter>();
    validFilter->AddPara(validPara);
    rsNode->SetUICompositingFilter(validFilter.get());

    auto zeroPara = std::make_shared<PixelStretchPara>();
    zeroPara->SetStretchPercent(Vector4f(0.0f, 0.0f, 0.0f, 0.0f));
    auto zeroFilter = std::make_unique<Filter>();
    zeroFilter->AddPara(zeroPara);
    rsNode->SetUICompositingFilter(zeroFilter.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto coverageModifier = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(modifier);
    // The object is kept for the animation endpoint; the zero values make it an invalid effect.
    auto installed = coverageModifier->GetCoverageNGFilter();
    ASSERT_NE(installed, nullptr);
    ASSERT_EQ(installed->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
    auto zeroNgFilter = std::static_pointer_cast<RSNGPixelStretchPercentFilter>(installed);
    EXPECT_FLOAT_EQ(zeroNgFilter->Getter<PixelStretchPercentLeftTag>()->Get(), 0.f);
    EXPECT_FLOAT_EQ(zeroNgFilter->Getter<PixelStretchPercentTopTag>()->Get(), 0.f);
    EXPECT_FLOAT_EQ(zeroNgFilter->Getter<PixelStretchPercentRightTag>()->Get(), 0.f);
    EXPECT_FLOAT_EQ(zeroNgFilter->Getter<PixelStretchPercentBottomTag>()->Get(), 0.f);
}

/**
 * @tc.name: SetUICompositingFilterKeepsPixelStretchOutOfCompositingChain
 * @tc.desc: PIXEL_STRETCH goes to the coverage slot while other effects still form the compositing chain.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterKeepsPixelStretchOutOfCompositingChain, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto pixelStretchPara = std::make_shared<PixelStretchPara>();
    pixelStretchPara->SetStretchPercent(Vector4f(0.1f, 0.2f, 0.3f, 0.4f));
    pixelStretchPara->SetTileMode(Drawing::TileMode::CLAMP);
    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(std::make_shared<EdgeLightPara>());
    filterObj->AddPara(pixelStretchPara);
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    auto compositingFilter = compositingModifier->GetNGFilterBase();
    ASSERT_NE(compositingFilter, nullptr);
    EXPECT_EQ(compositingFilter->GetType(), RSNGEffectType::EDGE_LIGHT);
    EXPECT_EQ(compositingFilter->GetEffectCount(), 1);

    auto coverageModifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCoverageFilterModifier::Type);
    ASSERT_NE(coverageModifier, nullptr);
    auto pixelStretchFilter = std::static_pointer_cast<ModifierNG::RSCoverageFilterModifier>(coverageModifier)
        ->GetCoverageNGFilter();
    ASSERT_NE(pixelStretchFilter, nullptr);
    EXPECT_EQ(pixelStretchFilter->GetType(), RSNGEffectType::PIXEL_STRETCH_PERCENT);
}

/**
 * @tc.name: SetUICompositingFilterClearsOldNGFilter
 * @tc.desc: Setting a filter without whitelisted effects removes the previous NG filter chain.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterClearsOldNGFilter, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto ngFilterObj = std::make_unique<Filter>();
    ngFilterObj->AddPara(std::make_shared<EdgeLightPara>());
    rsNode->SetUICompositingFilter(ngFilterObj.get());

    auto blurPara = std::make_shared<FilterBlurPara>();
    blurPara->SetRadius(6.f);
    auto blurFilterObj = std::make_unique<Filter>();
    blurFilterObj->AddPara(blurPara);
    rsNode->SetUICompositingFilter(blurFilterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    EXPECT_EQ(compositingModifier->GetNGFilterBase(), nullptr);
    EXPECT_FLOAT_EQ(compositingModifier->GetForegroundBlurRadiusX(), 6.f);
}

/**
 * @tc.name: SetUICompositingFilterHandlesRadiusGradientBlurAndUnknown
 * @tc.desc: RADIUS_GRADIENT_BLUR sets linear gradient blur para and unknown FilterPara hits default branch.
 * @tc.type: FUNC
 */
HWTEST_F(RSCompositingFilterNodeTest, SetUICompositingFilterHandlesRadiusGradientBlurAndUnknown, TestSize.Level1)
{
    auto rsNode = RSCanvasNode::Create();
    auto radiusGradPara = std::make_shared<RadiusGradientBlurPara>();
    radiusGradPara->SetBlurRadius(10.f);
    radiusGradPara->SetFractionStops({ { 0.f, 0.f }, { 1.f, 1.f } });
    radiusGradPara->SetDirection(GradientDirection::BOTTOM);
    auto unknownPara = std::make_shared<FilterPara>();
    unknownPara->type_ = FilterPara::NONE;

    auto filterObj = std::make_unique<Filter>();
    filterObj->AddPara(radiusGradPara);
    filterObj->AddPara(unknownPara);
    rsNode->SetUICompositingFilter(filterObj.get());

    auto modifier = rsNode->GetModifierCreatedBySetter(ModifierNG::RSCompositingFilterModifier::Type);
    ASSERT_NE(modifier, nullptr);
    auto compositingModifier = std::static_pointer_cast<ModifierNG::RSCompositingFilterModifier>(modifier);
    auto linearGradPara = compositingModifier->GetLinearGradientBlurPara();
    ASSERT_NE(linearGradPara, nullptr);
    EXPECT_TRUE(linearGradPara->isRadiusGradient_);
    EXPECT_EQ(compositingModifier->GetNGFilterBase(), nullptr);
}
} // namespace OHOS::Rosen
