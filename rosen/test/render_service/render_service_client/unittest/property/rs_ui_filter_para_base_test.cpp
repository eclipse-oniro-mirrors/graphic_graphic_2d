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
#include "ui_effect/filter/include/filter_bezier_warp_para.h"
#include "ui_effect/filter/include/filter_blur_para.h"
#include "ui_effect/filter/include/filter_color_gradient_para.h"
#include "ui_effect/filter/include/filter_content_light_para.h"
#include "ui_effect/filter/include/filter_direction_light_para.h"
#include "ui_effect/filter/include/filter_dispersion_para.h"
#include "ui_effect/filter/include/filter_displacement_distort_para.h"
#include "ui_effect/filter/include/filter_color_gradient_para.h"
#include "ui_effect/filter/include/filter_dispersion_para.h"
#include "ui_effect/filter/include/filter_edge_light_para.h"
#include "ui_effect/filter/include/filter_frosted_glass_blur_para.h"
#include "ui_effect/filter/include/filter_frosted_glass_para.h"
#include "ui_effect/filter/include/filter_gasify_scale_twist_para.h"
#include "ui_effect/filter/include/filter_gasify_para.h"
#include "ui_effect/filter/include/filter_gasify_blur_para.h"
#include "ui_effect/filter/include/filter_para.h"
#include "ui_effect/filter/include/filter_mask_transition_para.h"
#include "ui_effect/filter/include/filter_variable_radius_blur_para.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSUIFilterParaBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSUIFilterParaBaseTest::SetUpTestCase() {}
void RSUIFilterParaBaseTest::TearDownTestCase() {}
void RSUIFilterParaBaseTest::SetUp() {}
void RSUIFilterParaBaseTest::TearDown() {}

/**
 * @tc.name: RSNGFilterBaseCreate
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(RSUIFilterParaBaseTest, RSNGFilterBaseCreate001, TestSize.Level1)
{
    auto filter1 = RSNGFilterBase::Create(RSNGEffectType::BLUR);
    EXPECT_NE(filter1, nullptr);
    EXPECT_EQ(filter1->GetType(), RSNGEffectType::BLUR);

    auto filter2 = RSNGFilterBase::Create(RSNGEffectType::MASK_TRANSITION);
    EXPECT_NE(filter2, nullptr);
    EXPECT_EQ(filter2->GetType(), RSNGEffectType::MASK_TRANSITION);

    auto filter3 = RSNGFilterBase::Create(RSNGEffectType::DIRECTION_LIGHT);
    EXPECT_NE(filter3, nullptr);
    EXPECT_EQ(filter3->GetType(), RSNGEffectType::DIRECTION_LIGHT);

    auto filter4 = RSNGFilterBase::Create(RSNGEffectType::VARIABLE_RADIUS_BLUR);
    EXPECT_NE(filter4, nullptr);
    EXPECT_EQ(filter4->GetType(), RSNGEffectType::VARIABLE_RADIUS_BLUR);

    auto filter5 = RSNGFilterBase::Create(RSNGEffectType::BEZIER_WARP);
    EXPECT_NE(filter5, nullptr);
    EXPECT_EQ(filter5->GetType(), RSNGEffectType::BEZIER_WARP);

    auto filter6 = RSNGFilterBase::Create(RSNGEffectType::CONTENT_LIGHT);
    EXPECT_NE(filter6, nullptr);
    EXPECT_EQ(filter6->GetType(), RSNGEffectType::CONTENT_LIGHT);

    auto filter7 = RSNGFilterBase::Create(RSNGEffectType::GRID_WARP);
    EXPECT_NE(filter7, nullptr);
    EXPECT_EQ(filter7->GetType(), RSNGEffectType::GRID_WARP);
}

/**
 * @tc.name: RSNGFilterBaseCreate
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(RSUIFilterParaBaseTest, RSNGFilterBaseCreate002, TestSize.Level1)
{
    EXPECT_EQ(RSNGFilterBase::Create(nullptr), nullptr);

    auto para1 = std::make_shared<DisplacementDistortPara>();
    auto filter1 = RSNGFilterBase::Create(para1);
    EXPECT_NE(filter1, nullptr);

    auto para2 = std::make_shared<EdgeLightPara>();
    auto filter2 = RSNGFilterBase::Create(para2);
    EXPECT_NE(filter2, nullptr);

    auto para3 = std::make_shared<DirectionLightPara>();
    auto filter3 = RSNGFilterBase::Create(para3);
    EXPECT_NE(filter3, nullptr);

    auto para4 = std::make_shared<MaskTransitionPara>();
    auto filter4 = RSNGFilterBase::Create(para4);
    EXPECT_NE(filter4, nullptr);

    auto para5 = std::make_shared<DispersionPara>();
    auto filter5 = RSNGFilterBase::Create(para5);
    EXPECT_NE(filter5, nullptr);

    auto para6 = std::make_shared<ColorGradientPara>();
    auto filter6 = RSNGFilterBase::Create(para6);
    EXPECT_NE(filter6, nullptr);

    auto para7 = std::make_shared<VariableRadiusBlurPara>();
    auto filter7 = RSNGFilterBase::Create(para7);
    EXPECT_NE(filter7, nullptr);

    auto para8 = std::make_shared<BezierWarpPara>();
    auto filter8 = RSNGFilterBase::Create(para8);
    EXPECT_NE(filter8, nullptr);

    auto para9 = std::make_shared<ContentLightPara>();
    auto filter9 = RSNGFilterBase::Create(para9);
    EXPECT_NE(filter9, nullptr);

    auto para10 = std::make_shared<GasifyScaleTwistPara>();
    auto filter10 = RSNGFilterBase::Create(para10);
    EXPECT_NE(filter10, nullptr);
 
    auto para11 = std::make_shared<GasifyBlurPara>();
    auto filter11 = RSNGFilterBase::Create(para11);
    EXPECT_NE(filter11, nullptr);
 
    auto para12 = std::make_shared<GasifyPara>();
    auto filter12 = RSNGFilterBase::Create(para12);
    EXPECT_NE(filter12, nullptr);

    auto para13 = std::make_shared<FrostedGlassBlurPara>();
    auto filter13 = RSNGFilterBase::Create(para13);
    EXPECT_NE(filter13, nullptr);
}

/**
 * @tc.name: RSNGFilterBaseCreate
 * @tc.desc:
 * @tc.type:FUNC
 */
HWTEST_F(RSUIFilterParaBaseTest, RSNGFilterBaseCreate003, TestSize.Level1)
{
    EXPECT_EQ(RSNGFilterBase::Create(nullptr), nullptr);
 
    auto para1 = std::make_shared<FrostedGlassPara>();
    auto filter1 = RSNGFilterBase::Create(para1);
    EXPECT_NE(filter1, nullptr);
}
} // namespace OHOS::Rosen