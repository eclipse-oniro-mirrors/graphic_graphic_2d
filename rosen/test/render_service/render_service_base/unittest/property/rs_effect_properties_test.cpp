/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, Hardware
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cmath>
#include <gtest/gtest.h>
#include <limits>

#include "property/rs_effect_properties.h"

#include "effect/rs_render_filter_base.h"
#include "effect/rs_render_shader_base.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_path.h"
#include "render/rs_shadow.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class RSEffectPropertiesTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSEffectPropertiesTest::SetUpTestCase() {}
void RSEffectPropertiesTest::TearDownTestCase() {}
void RSEffectPropertiesTest::SetUp() {}
void RSEffectPropertiesTest::TearDown() {}

/**
 * @tc.name: EffectParamsLazyCreate001
 * @tc.desc: test HasXXXEffect and const/non-const GetXXXEffect lazy creation for all five effect params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, EffectParamsLazyCreate001, TestSize.Level1)
{
    RSEffectProperties properties;
    const RSEffectProperties& constProperties = properties;
    EXPECT_EQ(constProperties.GetFilterEffect(), nullptr);
    EXPECT_EQ(constProperties.GetShaderEffect(), nullptr);
    EXPECT_EQ(constProperties.GetBlenderEffect(), nullptr);
    EXPECT_EQ(constProperties.GetNodesEffect(), nullptr);
    EXPECT_EQ(constProperties.GetDepthEffect(), nullptr);

    auto& filter = properties.GetFilterEffect();
    EXPECT_NE(&filter, nullptr);
    EXPECT_NE(constProperties.GetFilterEffect(), nullptr);

    auto& shader = properties.GetShaderEffect();
    EXPECT_NE(&shader, nullptr);
    EXPECT_NE(constProperties.GetShaderEffect(), nullptr);

    auto& blender = properties.GetBlenderEffect();
    EXPECT_NE(&blender, nullptr);
    EXPECT_NE(constProperties.GetBlenderEffect(), nullptr);

    auto& nodes = properties.GetNodesEffect();
    EXPECT_NE(&nodes, nullptr);
    EXPECT_NE(constProperties.GetNodesEffect(), nullptr);

    auto& depth = properties.GetDepthEffect();
    EXPECT_NE(&depth, nullptr);
    EXPECT_NE(constProperties.GetDepthEffect(), nullptr);
}

/**
 * @tc.name: SetNGetMotionBlurPara001
 * @tc.desc: test SetMotionBlurPara/GetMotionBlurPara with and without filter effect params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, SetNGetMotionBlurPara001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetMotionBlurPara(), nullptr);
    Vector2f scaleAnchor = Vector2f(0.f, 0.f);
    auto para = std::make_shared<MotionBlurParam>(1.f, scaleAnchor);
    properties.SetMotionBlurPara(para);
    EXPECT_EQ(properties.GetMotionBlurPara(), para);
    properties.SetMotionBlurPara(nullptr);
    EXPECT_EQ(properties.GetMotionBlurPara(), nullptr);
}

/**
 * @tc.name: WaterRipple001
 * @tc.desc: test SetWaterRippleProgress/GetWaterRippleProgress/SetWaterRippleParams/GetWaterRippleParams and
 *           IsWaterRippleValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, WaterRipple001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetWaterRippleProgress(), 0.0f);
    EXPECT_FALSE(properties.GetWaterRippleParams().has_value());
    EXPECT_FALSE(properties.IsWaterRippleValid());

    properties.SetWaterRippleProgress(0.5f);
    EXPECT_EQ(properties.GetWaterRippleProgress(), 0.5f);

    RSWaterRipplePara params;
    params.waveCount = 2;
    properties.SetWaterRippleParams(params);
    EXPECT_EQ(properties.GetWaterRippleParams(), params);
    EXPECT_TRUE(properties.IsWaterRippleValid());

    // waveCount out of range branches
    params.waveCount = 0;
    properties.SetWaterRippleParams(params);
    EXPECT_FALSE(properties.IsWaterRippleValid());
    params.waveCount = 4;
    properties.SetWaterRippleParams(params);
    EXPECT_FALSE(properties.IsWaterRippleValid());
    // waveCount boundary values
    params.waveCount = 1;
    properties.SetWaterRippleParams(params);
    EXPECT_TRUE(properties.IsWaterRippleValid());
    params.waveCount = 3;
    properties.SetWaterRippleParams(params);
    EXPECT_TRUE(properties.IsWaterRippleValid());
    // progress out of range branches
    params.waveCount = 2;
    properties.SetWaterRippleParams(params);
    properties.SetWaterRippleProgress(-0.1f);
    EXPECT_FALSE(properties.IsWaterRippleValid());
    properties.SetWaterRippleProgress(1.1f);
    EXPECT_FALSE(properties.IsWaterRippleValid());
    // params nullopt branch
    properties.SetWaterRippleProgress(0.5f);
    properties.SetWaterRippleParams(std::nullopt);
    EXPECT_FALSE(properties.IsWaterRippleValid());
}

/**
 * @tc.name: FlyOut001
 * @tc.desc: test SetFlyOutDegree/GetFlyOutDegree/SetFlyOutParams/GetFlyOutParams and IsFlyOutValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, FlyOut001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetFlyOutDegree(), 0.0f);
    EXPECT_FALSE(properties.GetFlyOutParams().has_value());
    EXPECT_FALSE(properties.IsFlyOutValid());

    properties.SetFlyOutDegree(0.5f);
    EXPECT_EQ(properties.GetFlyOutDegree(), 0.5f);
    RSFlyOutPara params;
    properties.SetFlyOutParams(params);
    EXPECT_EQ(properties.GetFlyOutParams(), params);
    EXPECT_TRUE(properties.IsFlyOutValid());

    // degree out of range branches
    properties.SetFlyOutDegree(-0.5f);
    EXPECT_FALSE(properties.IsFlyOutValid());
    properties.SetFlyOutDegree(1.5f);
    EXPECT_FALSE(properties.IsFlyOutValid());
    // params nullopt branch
    properties.SetFlyOutDegree(0.5f);
    properties.SetFlyOutParams(std::nullopt);
    EXPECT_FALSE(properties.IsFlyOutValid());
}

/**
 * @tc.name: Spherize001
 * @tc.desc: test SetSpherize/GetSpherize and IsSpherizeValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, Spherize001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetSpherize(), 0.f);
    EXPECT_FALSE(properties.IsSpherizeValid());

    properties.SetSpherize(0.5f);
    EXPECT_EQ(properties.GetSpherize(), 0.5f);
    EXPECT_TRUE(properties.IsSpherizeValid());

    properties.SetSpherize(0.0005f);
    EXPECT_FALSE(properties.IsSpherizeValid());
    properties.SetSpherize(-1.f);
    EXPECT_FALSE(properties.IsSpherizeValid());
}

/**
 * @tc.name: Spherize002
 * @tc.desc: degree above 1.0 keeps compat behavior (still valid); non-finite degree is invalid
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, Spherize002, TestSize.Level1)
{
    RSEffectProperties properties;
    // compat: degree above 1.0 is still valid, no upper bound check
    properties.SetSpherize(1.2f);
    EXPECT_TRUE(properties.IsSpherizeValid());

    // fix: non-finite degree is invalid
    properties.SetSpherize(std::numeric_limits<float>::quiet_NaN());
    EXPECT_FALSE(properties.IsSpherizeValid());
    properties.SetSpherize(std::numeric_limits<float>::infinity());
    EXPECT_FALSE(properties.IsSpherizeValid());
    properties.SetSpherize(-std::numeric_limits<float>::infinity());
    EXPECT_FALSE(properties.IsSpherizeValid());
}

/**
 * @tc.name: LightUpEffect001
 * @tc.desc: test SetLightUpEffect/GetLightUpEffect and IsLightUpEffectValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, LightUpEffect001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetLightUpEffect(), 1.0f);
    EXPECT_FALSE(properties.IsLightUpEffectValid());

    properties.SetLightUpEffect(0.5f);
    EXPECT_EQ(properties.GetLightUpEffect(), 0.5f);
    EXPECT_TRUE(properties.IsLightUpEffectValid());

    properties.SetLightUpEffect(-0.5f);
    EXPECT_FALSE(properties.IsLightUpEffectValid());
    properties.SetLightUpEffect(1.0f);
    EXPECT_FALSE(properties.IsLightUpEffectValid());
}

/**
 * @tc.name: ForegroundEffectRadius001
 * @tc.desc: test SetForegroundEffectRadius/GetForegroundEffectRadius and IsForegroundEffectRadiusValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ForegroundEffectRadius001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetForegroundEffectRadius(), 0.f);
    EXPECT_FALSE(properties.IsForegroundEffectRadiusValid());

    // radius must be greater than 1.001 to be valid
    properties.SetForegroundEffectRadius(2.f);
    EXPECT_EQ(properties.GetForegroundEffectRadius(), 2.f);
    EXPECT_TRUE(properties.IsForegroundEffectRadiusValid());

    properties.SetForegroundEffectRadius(0.5f);
    EXPECT_FALSE(properties.IsForegroundEffectRadiusValid());
}

/**
 * @tc.name: LinearGradientBlurPara001
 * @tc.desc: test SetLinearGradientBlurPara/GetLinearGradientBlurPara and IfLinearGradientBlurInvalid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, LinearGradientBlurPara001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetLinearGradientBlurPara(), nullptr);
    // no para, invalid check should do nothing
    properties.IfLinearGradientBlurInvalid();
    EXPECT_EQ(properties.GetLinearGradientBlurPara(), nullptr);

    auto para = std::make_shared<RSLinearGradientBlurPara>(1.f,
        std::vector<std::pair<float, float>> { { 0.f, 1.f } }, GradientDirection::LEFT);
    properties.SetLinearGradientBlurPara(para);
    EXPECT_EQ(properties.GetLinearGradientBlurPara(), para);
    // valid radius branch, para is kept
    properties.IfLinearGradientBlurInvalid();
    EXPECT_EQ(properties.GetLinearGradientBlurPara(), para);

    auto invalidPara = std::make_shared<RSLinearGradientBlurPara>(-1.f,
        std::vector<std::pair<float, float>> { { 0.f, 1.f } }, GradientDirection::LEFT);
    properties.SetLinearGradientBlurPara(invalidPara);
    properties.IfLinearGradientBlurInvalid();
    EXPECT_EQ(properties.GetLinearGradientBlurPara(), nullptr);
}

/**
 * @tc.name: GreyCoef001
 * @tc.desc: test SetGreyCoef/GetGreyCoef/IsGreyCoefNeedUpdate/SetGreyCoefNeedUpdate with and without filter effect
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GreyCoef001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetGreyCoef().has_value());
    EXPECT_FALSE(properties.IsGreyCoefNeedUpdate());
    // no filter effect params, update flag setter does nothing
    properties.SetGreyCoefNeedUpdate(true);
    EXPECT_FALSE(properties.IsGreyCoefNeedUpdate());

    Vector2f coef { 50.f, 50.f };
    properties.SetGreyCoef(coef);
    EXPECT_EQ(properties.GetGreyCoef(), coef);
    EXPECT_TRUE(properties.IsGreyCoefNeedUpdate());
    properties.SetGreyCoefNeedUpdate(false);
    EXPECT_FALSE(properties.IsGreyCoefNeedUpdate());
    properties.SetGreyCoef(std::nullopt);
    EXPECT_FALSE(properties.GetGreyCoef().has_value());
    EXPECT_TRUE(properties.IsGreyCoefNeedUpdate());
}

/**
 * @tc.name: CheckGreyCoef001
 * @tc.desc: test CheckGreyCoef branches: no value, valid value, invalid x, invalid y and both zero
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, CheckGreyCoef001, TestSize.Level1)
{
    RSEffectProperties properties;
    // no value branch
    properties.CheckGreyCoef();
    EXPECT_FALSE(properties.GetGreyCoef().has_value());

    // valid value branch
    properties.SetGreyCoef(Vector2f { 50.f, 50.f });
    properties.CheckGreyCoef();
    EXPECT_TRUE(properties.GetGreyCoef().has_value());

    // invalid x branch
    properties.SetGreyCoef(Vector2f { -1.f, 50.f });
    properties.CheckGreyCoef();
    EXPECT_FALSE(properties.GetGreyCoef().has_value());

    // invalid y branch
    properties.SetGreyCoef(Vector2f { 50.f, 128.f });
    properties.CheckGreyCoef();
    EXPECT_FALSE(properties.GetGreyCoef().has_value());

    // both zero branch
    properties.SetGreyCoef(Vector2f { 0.f, 0.f });
    properties.CheckGreyCoef();
    EXPECT_FALSE(properties.GetGreyCoef().has_value());
}

/**
 * @tc.name: DynamicDimDegree001
 * @tc.desc: test SetDynamicDimDegree/GetDynamicDimDegree and IsDynamicDimValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, DynamicDimDegree001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetDynamicDimDegree().has_value());
    EXPECT_FALSE(properties.IsDynamicDimValid());

    properties.SetDynamicDimDegree(0.5f);
    EXPECT_EQ(properties.GetDynamicDimDegree(), 0.5f);
    EXPECT_TRUE(properties.IsDynamicDimValid());

    properties.SetDynamicDimDegree(1.5f);
    EXPECT_FALSE(properties.IsDynamicDimValid());
    properties.SetDynamicDimDegree(-0.5f);
    EXPECT_FALSE(properties.IsDynamicDimValid());
    properties.SetDynamicDimDegree(std::nullopt);
    EXPECT_FALSE(properties.IsDynamicDimValid());
}

/**
 * @tc.name: DynamicLightUp001
 * @tc.desc: test SetDynamicLightUpRate/SetDynamicLightUpDegree/Get/IsDynamicLightUpValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, DynamicLightUp001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetDynamicLightUpRate(), 0.f);
    EXPECT_EQ(properties.GetDynamicLightUpDegree(), 0.f);
    EXPECT_FALSE(properties.IsDynamicLightUpValid());
    // nullopt rate without para, should not create para
    properties.SetDynamicLightUpRate(std::nullopt);
    EXPECT_EQ(properties.GetDynamicLightUpRate(), 0.f);
    properties.SetDynamicLightUpDegree(std::nullopt);
    EXPECT_EQ(properties.GetDynamicLightUpDegree(), 0.f);

    properties.SetDynamicLightUpRate(0.5f);
    properties.SetDynamicLightUpDegree(0.5f);
    EXPECT_EQ(properties.GetDynamicLightUpRate(), 0.5f);
    EXPECT_EQ(properties.GetDynamicLightUpDegree(), 0.5f);
    EXPECT_TRUE(properties.IsDynamicLightUpValid());

    // rate reset branch, para exists
    properties.SetDynamicLightUpRate(std::nullopt);
    EXPECT_EQ(properties.GetDynamicLightUpRate(), 0.f);
    EXPECT_FALSE(properties.IsDynamicLightUpValid());

    // degree out of range branches
    properties.SetDynamicLightUpRate(0.5f);
    properties.SetDynamicLightUpDegree(2.0f);
    EXPECT_FALSE(properties.IsDynamicLightUpValid());
    properties.SetDynamicLightUpDegree(-1.5f);
    EXPECT_FALSE(properties.IsDynamicLightUpValid());
    // degree reset branch
    properties.SetDynamicLightUpDegree(std::nullopt);
    EXPECT_EQ(properties.GetDynamicLightUpDegree(), 0.f);
    EXPECT_TRUE(properties.IsDynamicLightUpValid());
}

/**
 * @tc.name: ColorParamsSetNGet001
 * @tc.desc: test Set/Get of GrayScale, Brightness, Contrast, Saturate, Sepia, Invert, HueRotate, AiInvert,
 *           SystemBarEffect, ColorAdaptive and GetColorFilter with and without filter effect params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ColorParamsSetNGet001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetGrayScale().has_value());
    EXPECT_FALSE(properties.GetBrightness().has_value());
    EXPECT_FALSE(properties.GetContrast().has_value());
    EXPECT_FALSE(properties.GetSaturate().has_value());
    EXPECT_FALSE(properties.GetSepia().has_value());
    EXPECT_FALSE(properties.GetInvert().has_value());
    EXPECT_FALSE(properties.GetHueRotate().has_value());
    EXPECT_FALSE(properties.GetAiInvert().has_value());
    EXPECT_FALSE(properties.GetSystemBarEffect());
    EXPECT_FALSE(properties.GetColorAdaptive());
    EXPECT_EQ(properties.GetColorFilter(), nullptr);

    std::optional<float> value = 0.5f;
    properties.SetGrayScale(value);
    properties.SetBrightness(value);
    properties.SetContrast(value);
    properties.SetSaturate(value);
    properties.SetSepia(value);
    properties.SetInvert(value);
    properties.SetHueRotate(value);
    properties.SetAiInvert(Vector4f { 1.f, 1.f, 1.f, 1.f });
    properties.SetSystemBarEffect(true);
    properties.SetColorAdaptive(true);
    EXPECT_EQ(properties.GetGrayScale(), value);
    EXPECT_EQ(properties.GetBrightness(), value);
    EXPECT_EQ(properties.GetContrast(), value);
    EXPECT_EQ(properties.GetSaturate(), value);
    EXPECT_EQ(properties.GetSepia(), value);
    EXPECT_EQ(properties.GetInvert(), value);
    EXPECT_EQ(properties.GetHueRotate(), value);
    EXPECT_TRUE(properties.GetAiInvert().has_value());
    EXPECT_TRUE(properties.GetSystemBarEffect());
    EXPECT_TRUE(properties.GetColorAdaptive());
}

/**
 * @tc.name: ColorParamsSetNGet002
 * @tc.desc: test Set/Get of GrayScale, Brightness, Contrast, Saturate, Sepia, Invert, HueRotate, AiInvert,
 *           SystemBarEffect, ColorAdaptive and GetColorFilter with and without filter effect params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ColorParamsSetNGet002, TestSize.Level1)
{
    RSEffectProperties properties;
    properties.SetGrayScale(std::nullopt);
    properties.SetBrightness(std::nullopt);
    properties.SetContrast(std::nullopt);
    properties.SetSaturate(std::nullopt);
    properties.SetSepia(std::nullopt);
    properties.SetInvert(std::nullopt);
    properties.SetHueRotate(std::nullopt);
    properties.SetAiInvert(std::nullopt);
    properties.SetSystemBarEffect(false);
    properties.SetColorAdaptive(false);
    EXPECT_FALSE(properties.GetGrayScale().has_value());
    EXPECT_FALSE(properties.GetBrightness().has_value());
    EXPECT_FALSE(properties.GetContrast().has_value());
    EXPECT_FALSE(properties.GetSaturate().has_value());
    EXPECT_FALSE(properties.GetSepia().has_value());
    EXPECT_FALSE(properties.GetInvert().has_value());
    EXPECT_FALSE(properties.GetHueRotate().has_value());
    EXPECT_FALSE(properties.GetAiInvert().has_value());
    EXPECT_FALSE(properties.GetSystemBarEffect());
    EXPECT_FALSE(properties.GetColorAdaptive());
}

/**
 * @tc.name: GenerateColorFilter001
 * @tc.desc: test GenerateColorFilter with no color params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GenerateColorFilter());
}

/**
 * @tc.name: GenerateColorFilter002
 * @tc.desc: test GenerateColorFilter with each single color param, including skip branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter002, TestSize.Level1)
{
    // grayScale branch
    {
        RSEffectProperties properties;
        properties.SetGrayScale(0.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // brightness skip branch (NearEqual 1.0) and generate branch
    {
        RSEffectProperties properties;
        properties.SetBrightness(1.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetBrightness(1.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // contrast skip branch and generate branch
    {
        RSEffectProperties properties;
        properties.SetContrast(1.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetContrast(0.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // saturate skip branches (NearEqual 1.0 and negative) and generate branch
    {
        RSEffectProperties properties;
        properties.SetSaturate(1.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetSaturate(-1.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetSaturate(0.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
}

/**
 * @tc.name: GenerateColorFilter003
 * @tc.desc: test GenerateColorFilter with each single color param, including skip branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter003, TestSize.Level1)
{
    // sepia skip branch and generate branch
    {
        RSEffectProperties properties;
        properties.SetSepia(0.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetSepia(0.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // invert skip branch, generate branch and clamp branch
    {
        RSEffectProperties properties;
        properties.SetInvert(0.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetInvert(0.5f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
        properties.SetInvert(2.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // hueRotate skip branch and generate branch
    {
        RSEffectProperties properties;
        properties.SetHueRotate(0.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetHueRotate(100.0f);
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
    // colorBlend skip branch (transparent) and generate branch
    {
        RSEffectProperties properties;
        properties.SetColorBlend(RgbPalette::Transparent());
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_EQ(properties.GetColorFilter(), nullptr);
        properties.SetColorBlend(RgbPalette::Red());
        EXPECT_TRUE(properties.GenerateColorFilter());
        EXPECT_NE(properties.GetColorFilter(), nullptr);
    }
}

/**
 * @tc.name: GenerateColorFilter004
 * @tc.desc: test GenerateColorFilter with all color params set, covering compose with existing filter
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter004, TestSize.Level1)
{
    RSEffectProperties properties;
    properties.SetGrayScale(0.5f);
    properties.SetBrightness(1.5f);
    properties.SetContrast(0.5f);
    properties.SetSaturate(0.5f);
    properties.SetSepia(0.5f);
    properties.SetInvert(0.5f);
    properties.SetHueRotate(100.0f);
    properties.SetColorBlend(RgbPalette::Red());
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);

    // second generation resets filter first, grayScale branch composes with previous filter
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
}

/**
 * @tc.name: GenerateColorFilter005
 * @tc.desc: test GenerateColorFilter hueRotate types 0/1/2 and degree wrap-around loop
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter005, TestSize.Level1)
{
    RSEffectProperties properties;
    // type 0
    properties.SetHueRotate(100.0f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    // type 1
    properties.SetHueRotate(200.0f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    // type 2
    properties.SetHueRotate(300.0f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    // while loop subtracts 360
    properties.SetHueRotate(720.0f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
}

/**
 * @tc.name: GenerateColorFilter006
 * @tc.desc: test GenerateColorFilter hueRotate validity: non-finite input skipped, fmod result in (359.999, 360)
 *           subtracts 360 once, other wrapped values kept as is
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, GenerateColorFilter006, TestSize.Level1)
{
    RSEffectProperties properties;
    // non-finite values are rejected by validity check, no filter generated
    properties.SetHueRotate(INFINITY);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_EQ(properties.GetColorFilter(), nullptr);
    properties.SetHueRotate(-INFINITY);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_EQ(properties.GetColorFilter(), nullptr);
    properties.SetHueRotate(NAN);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_EQ(properties.GetColorFilter(), nullptr);
    // fmod result in (359.999, 360) hits epsilon edge and subtracts 360 once
    properties.SetHueRotate(359.9995f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    properties.SetHueRotate(719.9995f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    // other wrapped values skip the subtraction branch
    properties.SetHueRotate(1080.0f);
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
    // extremely large finite angle deadlooped the old while loop, now normalized by fmod directly
    properties.SetHueRotate(std::numeric_limits<float>::max());
    EXPECT_TRUE(properties.GenerateColorFilter());
    EXPECT_NE(properties.GetColorFilter(), nullptr);
}

/**
 * @tc.name: BackgroundBlur001
 * @tc.desc: test background blur radius/saturation/brightness/maskColor/colorMode/radiusX/radiusY set/get and
 *           validity branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, BackgroundBlur001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetBackgroundBlurRadius(), 0.f);
    EXPECT_FALSE(properties.IsBackgroundBlurRadiusValid());
    EXPECT_EQ(properties.GetBackgroundBlurSaturation(), 1.f);
    EXPECT_FALSE(properties.IsBackgroundBlurSaturationValid());
    EXPECT_EQ(properties.GetBackgroundBlurBrightness(), 1.f);
    EXPECT_FALSE(properties.IsBackgroundBlurBrightnessValid());
    EXPECT_EQ(properties.GetBackgroundBlurMaskColor(), RSColor());
    EXPECT_FALSE(properties.IsBackgroundBlurMaskColorValid());
    EXPECT_EQ(properties.GetBackgroundBlurColorMode(), BLUR_COLOR_MODE::DEFAULT);
    EXPECT_EQ(properties.GetBackgroundBlurRadiusX(), 0.f);
    EXPECT_FALSE(properties.IsBackgroundBlurRadiusXValid());
    EXPECT_EQ(properties.GetBackgroundBlurRadiusY(), 0.f);
    EXPECT_FALSE(properties.IsBackgroundBlurRadiusYValid());

    // first setter call creates para, second call reuses it
    properties.SetBackgroundBlurRadius(1.f);
    properties.SetBackgroundBlurRadius(2.f);
    EXPECT_EQ(properties.GetBackgroundBlurRadius(), 2.f);
    EXPECT_TRUE(properties.IsBackgroundBlurRadiusValid());

    properties.SetBackgroundBlurSaturation(0.5f);
    properties.SetBackgroundBlurSaturation(0.8f);
    EXPECT_EQ(properties.GetBackgroundBlurSaturation(), 0.8f);
    EXPECT_TRUE(properties.IsBackgroundBlurSaturationValid());
    properties.SetBackgroundBlurSaturation(-0.5f);
    EXPECT_FALSE(properties.IsBackgroundBlurSaturationValid());

    properties.SetBackgroundBlurBrightness(0.5f);
    properties.SetBackgroundBlurBrightness(0.8f);
    EXPECT_EQ(properties.GetBackgroundBlurBrightness(), 0.8f);
    EXPECT_TRUE(properties.IsBackgroundBlurBrightnessValid());
    properties.SetBackgroundBlurBrightness(-0.5f);
    EXPECT_FALSE(properties.IsBackgroundBlurBrightnessValid());

    Color maskColor = Color::FromArgbInt(0xFF0000FF);
    properties.SetBackgroundBlurMaskColor(maskColor);
    properties.SetBackgroundBlurMaskColor(maskColor);
    EXPECT_EQ(properties.GetBackgroundBlurMaskColor(), maskColor);
    EXPECT_TRUE(properties.IsBackgroundBlurMaskColorValid());

    properties.SetBackgroundBlurColorMode(BLUR_COLOR_MODE::AVERAGE);
    properties.SetBackgroundBlurColorMode(BLUR_COLOR_MODE::AVERAGE);
    EXPECT_EQ(properties.GetBackgroundBlurColorMode(), BLUR_COLOR_MODE::AVERAGE);

    properties.SetBackgroundBlurRadiusX(1.f);
    properties.SetBackgroundBlurRadiusX(2.f);
    EXPECT_EQ(properties.GetBackgroundBlurRadiusX(), 2.f);
    EXPECT_TRUE(properties.IsBackgroundBlurRadiusXValid());

    properties.SetBackgroundBlurRadiusY(1.f);
    properties.SetBackgroundBlurRadiusY(2.f);
    EXPECT_EQ(properties.GetBackgroundBlurRadiusY(), 2.f);
    EXPECT_TRUE(properties.IsBackgroundBlurRadiusYValid());
}

/**
 * @tc.name: BgBlurDisableSystemAdaptation001
 * @tc.desc: test SetBgBlurDisableSystemAdaptation/GetBgBlurDisableSystemAdaptation branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, BgBlurDisableSystemAdaptation001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_TRUE(properties.GetBgBlurDisableSystemAdaptation());
    properties.SetBgBlurDisableSystemAdaptation(false);
    EXPECT_FALSE(properties.GetBgBlurDisableSystemAdaptation());
    properties.SetBgBlurDisableSystemAdaptation(true);
    EXPECT_TRUE(properties.GetBgBlurDisableSystemAdaptation());
}

/**
 * @tc.name: ForegroundBlur001
 * @tc.desc: test foreground blur radius/saturation/brightness/maskColor/colorMode/radiusX/radiusY set/get and
 *           validity branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ForegroundBlur001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetCompositingBlurRadius(), 0.f);
    EXPECT_FALSE(properties.IsCompositingBlurRadiusValid());
    EXPECT_EQ(properties.GetCompositingBlurSaturation(), 1.f);
    EXPECT_TRUE(properties.IsCompositingBlurSaturationValid());
    EXPECT_EQ(properties.GetCompositingBlurBrightness(), 1.f);
    EXPECT_TRUE(properties.IsCompositingBlurBrightnessValid());
    EXPECT_EQ(properties.GetCompositingBlurMaskColor(), RSColor());
    EXPECT_FALSE(properties.IsCompositingBlurMaskColorValid());
    EXPECT_EQ(properties.GetCompositingBlurColorMode(), BLUR_COLOR_MODE::DEFAULT);
    EXPECT_EQ(properties.GetCompositingBlurRadiusX(), 0.f);
    EXPECT_FALSE(properties.IsCompositingBlurRadiusXValid());
    EXPECT_EQ(properties.GetCompositingBlurRadiusY(), 0.f);
    EXPECT_FALSE(properties.IsCompositingBlurRadiusYValid());
    EXPECT_TRUE(properties.GetCtBlurDisableSystemAdaptation());

    properties.SetCompositingBlurRadius(1.f);
    properties.SetCompositingBlurRadius(2.f);
    EXPECT_EQ(properties.GetCompositingBlurRadius(), 2.f);
    EXPECT_TRUE(properties.IsCompositingBlurRadiusValid());

    properties.SetCompositingBlurSaturation(1.5f);
    properties.SetCompositingBlurSaturation(1.8f);
    EXPECT_EQ(properties.GetCompositingBlurSaturation(), 1.8f);
    EXPECT_TRUE(properties.IsCompositingBlurSaturationValid());
    properties.SetCompositingBlurSaturation(0.8f);
    EXPECT_FALSE(properties.IsCompositingBlurSaturationValid());

    properties.SetCompositingBlurBrightness(1.5f);
    properties.SetCompositingBlurBrightness(1.8f);
    EXPECT_EQ(properties.GetCompositingBlurBrightness(), 1.8f);
    EXPECT_TRUE(properties.IsCompositingBlurBrightnessValid());
    properties.SetCompositingBlurBrightness(0.8f);
    EXPECT_FALSE(properties.IsCompositingBlurBrightnessValid());
}

/**
 * @tc.name: ForegroundBlur002
 * @tc.desc: test foreground blur radius/saturation/brightness/maskColor/colorMode/radiusX/radiusY set/get and
 *           validity branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ForegroundBlur002, TestSize.Level1)
{
    RSEffectProperties properties;
    Color maskColor = Color::FromArgbInt(0xFF00FF00);
    properties.SetCompositingBlurMaskColor(maskColor);
    properties.SetCompositingBlurMaskColor(maskColor);
    EXPECT_EQ(properties.GetCompositingBlurMaskColor(), maskColor);
    EXPECT_TRUE(properties.IsCompositingBlurMaskColorValid());

    properties.SetCompositingBlurColorMode(BLUR_COLOR_MODE::AVERAGE);
    properties.SetCompositingBlurColorMode(BLUR_COLOR_MODE::AVERAGE);
    EXPECT_EQ(properties.GetCompositingBlurColorMode(), BLUR_COLOR_MODE::AVERAGE);

    properties.SetCompositingBlurRadiusX(1.f);
    properties.SetCompositingBlurRadiusX(2.f);
    EXPECT_EQ(properties.GetCompositingBlurRadiusX(), 2.f);
    EXPECT_TRUE(properties.IsCompositingBlurRadiusXValid());

    properties.SetCompositingBlurRadiusY(1.f);
    properties.SetCompositingBlurRadiusY(2.f);
    EXPECT_EQ(properties.GetCompositingBlurRadiusY(), 2.f);
    EXPECT_TRUE(properties.IsCompositingBlurRadiusYValid());

    properties.SetCtBlurDisableSystemAdaptation(false);
    EXPECT_FALSE(properties.GetCtBlurDisableSystemAdaptation());
    properties.SetCtBlurDisableSystemAdaptation(true);
    EXPECT_TRUE(properties.GetCtBlurDisableSystemAdaptation());
}

/**
 * @tc.name: MaterialFilterValid001
 * @tc.desc: test IsBackgroundMaterialFilterValid and IsForegroundMaterialFilterValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, MaterialFilterValid001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.IsBackgroundMaterialFilterValid());
    EXPECT_FALSE(properties.IsForegroundMaterialFilterValid());

    properties.SetBackgroundBlurRadius(1.f);
    EXPECT_TRUE(properties.IsBackgroundMaterialFilterValid());

    RSEffectProperties brightnessProperties;
    brightnessProperties.SetBackgroundBlurBrightness(0.f);
    EXPECT_TRUE(brightnessProperties.IsBackgroundMaterialFilterValid());

    RSEffectProperties saturationProperties;
    saturationProperties.SetBackgroundBlurSaturation(0.5f);
    EXPECT_TRUE(saturationProperties.IsBackgroundMaterialFilterValid());

    RSEffectProperties fgProperties;
    fgProperties.SetCompositingBlurRadius(1.f);
    EXPECT_TRUE(fgProperties.IsForegroundMaterialFilterValid());
}

/**
 * @tc.name: AlwaysSnapshot001
 * @tc.desc: test SetAlwaysSnapshot/GetAlwaysSnapshot with and without filter effect params
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, AlwaysSnapshot001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetAlwaysSnapshot());
    properties.SetAlwaysSnapshot(true);
    EXPECT_TRUE(properties.GetAlwaysSnapshot());
    properties.SetAlwaysSnapshot(false);
    EXPECT_FALSE(properties.GetAlwaysSnapshot());
}

/**
 * @tc.name: NGRenderFilter001
 * @tc.desc: test Set/Get of background/foreground/material/compositing NG filters
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, NGRenderFilter001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetBackgroundNGFilter(), nullptr);
    EXPECT_EQ(properties.GetForegroundNGFilter(), nullptr);
    EXPECT_EQ(properties.GetMaterialNGFilter(), nullptr);
    EXPECT_EQ(properties.GetCompositingNGFilter(), nullptr);

    auto bgFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    properties.SetBackgroundNGFilter(bgFilter);
    EXPECT_EQ(properties.GetBackgroundNGFilter(), bgFilter);
    auto fgFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    properties.SetForegroundNGFilter(fgFilter);
    EXPECT_EQ(properties.GetForegroundNGFilter(), fgFilter);
    auto mtFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    properties.SetMaterialNGFilter(mtFilter);
    EXPECT_EQ(properties.GetMaterialNGFilter(), mtFilter);
    auto cgFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    properties.SetCompositingNGFilter(cgFilter);
    EXPECT_EQ(properties.GetCompositingNGFilter(), cgFilter);

    properties.SetBackgroundNGFilter(nullptr);
    properties.SetForegroundNGFilter(nullptr);
    properties.SetMaterialNGFilter(nullptr);
    properties.SetCompositingNGFilter(nullptr);
    EXPECT_EQ(properties.GetBackgroundNGFilter(), nullptr);
    EXPECT_EQ(properties.GetForegroundNGFilter(), nullptr);
    EXPECT_EQ(properties.GetMaterialNGFilter(), nullptr);
    EXPECT_EQ(properties.GetCompositingNGFilter(), nullptr);
}

/**
 * @tc.name: MaterialFilter001
 * @tc.desc: test GetMaterialFilter/SetMaterialFilter and GenerateMaterialFilter branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, MaterialFilter001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetMaterialFilter(), nullptr);

    // no NG filter branch
    properties.GenerateMaterialFilter();
    EXPECT_EQ(properties.GetMaterialFilter(), nullptr);

    // non frosted glass NG filter branch
    properties.SetMaterialNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    properties.GenerateMaterialFilter();
    ASSERT_NE(properties.GetMaterialFilter(), nullptr);
    EXPECT_EQ(properties.GetMaterialFilter()->GetFilterType(), RSFilter::COMPOUND_EFFECT);

    // frosted glass NG filter branch
    properties.SetMaterialNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS));
    properties.GenerateMaterialFilter();
    ASSERT_NE(properties.GetMaterialFilter(), nullptr);
    EXPECT_EQ(properties.GetMaterialFilter()->GetFilterType(), RSFilter::COMPOUND_EFFECT);

    // SetMaterialFilter overrides generated filter
    auto filter = std::make_shared<RSDrawingFilter>();
    properties.SetMaterialFilter(filter);
    EXPECT_EQ(properties.GetMaterialFilter(), filter);
}

/**
 * @tc.name: Distortion001
 * @tc.desc: test SetDistortionK/GetDistortionK/SetDistortionDirty/GetDistortionDirty/IsDistortionKValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, Distortion001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetDistortionK().has_value());
    EXPECT_FALSE(properties.IsDistortionKValid());
    EXPECT_FALSE(properties.GetDistortionDirty());

    // nullopt without para
    properties.SetDistortionK(std::nullopt);
    EXPECT_FALSE(properties.GetDistortionK().has_value());

    // valid range, dirty is true
    properties.SetDistortionK(0.5f);
    EXPECT_EQ(properties.GetDistortionK(), 0.5f);
    EXPECT_TRUE(properties.GetDistortionDirty());
    EXPECT_TRUE(properties.IsDistortionKValid());

    // out of valid range, dirty is false
    properties.SetDistortionK(2.0f);
    EXPECT_FALSE(properties.GetDistortionDirty());
    EXPECT_FALSE(properties.IsDistortionKValid());
    properties.SetDistortionK(-2.0f);
    EXPECT_FALSE(properties.IsDistortionKValid());

    // nullopt with para resets distortionPara_ to nullptr
    properties.SetDistortionK(std::nullopt);
    EXPECT_FALSE(properties.GetDistortionK().has_value());
    EXPECT_FALSE(properties.GetDistortionDirty());
    EXPECT_FALSE(properties.IsDistortionKValid());

    // K=0.0 is invalid (no filter created), K in [-1,0) U (0,1] is valid
    properties.SetDistortionK(0.0f);
    EXPECT_FALSE(properties.IsDistortionKValid());
    properties.SetDistortionK(-0.5f);
    EXPECT_TRUE(properties.IsDistortionKValid());
    properties.SetDistortionK(-1.0f);
    EXPECT_TRUE(properties.IsDistortionKValid());

    // SetDistortionDirty with existing para
    properties.SetDistortionK(0.5f);
    properties.SetDistortionDirty(false);
    EXPECT_FALSE(properties.GetDistortionDirty());
    properties.SetDistortionDirty(true);
    EXPECT_TRUE(properties.GetDistortionDirty());
}

/**
 * @tc.name: DistortionNullGuard001
 * @tc.desc: SetDistortionDirty is a no-op when distortionPara_ is null (early-return guard)
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, DistortionNullGuard001, TestSize.Level1)
{
    // Case 1: default-constructed RSEffectProperties; filterEffect_ and distortionPara_ both null
    RSEffectProperties properties;
    EXPECT_EQ(properties.filterEffect_, nullptr);

    // Early-return guard must prevent the write and avoid crashing
    properties.SetDistortionDirty(true);
    EXPECT_FALSE(properties.GetDistortionDirty());
    ASSERT_NE(properties.filterEffect_, nullptr);
    EXPECT_EQ(properties.GetFilterEffect().distortionPara_, nullptr);

    properties.SetDistortionDirty(false);
    EXPECT_FALSE(properties.GetDistortionDirty());
    EXPECT_EQ(properties.GetFilterEffect().distortionPara_, nullptr);

    // Case 2: filterEffect_ allocated (via unrelated setter) but distortionPara_ still null
    RSEffectProperties properties2;
    properties2.SetSpherize(0.5f);
    ASSERT_NE(properties2.filterEffect_, nullptr);
    ASSERT_EQ(properties2.GetFilterEffect().distortionPara_, nullptr);

    properties2.SetDistortionDirty(true);
    EXPECT_FALSE(properties2.GetDistortionDirty());
    EXPECT_EQ(properties2.GetFilterEffect().distortionPara_, nullptr);

    properties2.SetDistortionDirty(false);
    EXPECT_FALSE(properties2.GetDistortionDirty());
    EXPECT_EQ(properties2.GetFilterEffect().distortionPara_, nullptr);
}

/**
 * @tc.name: Attraction001
 * @tc.desc: test SetAttractionFraction/GetAttractionFraction/SetAttractionDstPoint/GetAttractionDstPoint/
 *           IsAttractionValid/Get/SetAttractionEffectCurrentDirtyRegion branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, Attraction001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetAttractionFraction(), 0.f);
    EXPECT_EQ(properties.GetAttractionDstPoint(), Vector2f(0.f, 0.f));
    EXPECT_EQ(properties.GetAttractionEffectCurrentDirtyRegion(), RectI(0, 0, 0, 0));
    EXPECT_FALSE(properties.IsAttractionValid());

    // valid fraction
    EXPECT_TRUE(properties.SetAttractionFraction(0.5f));
    EXPECT_EQ(properties.GetAttractionFraction(), 0.5f);
    EXPECT_TRUE(properties.IsAttractionValid());

    // invalid fraction
    EXPECT_FALSE(properties.SetAttractionFraction(0.0005f));
    EXPECT_EQ(properties.GetAttractionFraction(), 0.0005f);
    EXPECT_FALSE(properties.IsAttractionValid());

    Vector2f dstPoint { 1.f, 2.f };
    properties.SetAttractionDstPoint(dstPoint);
    EXPECT_EQ(properties.GetAttractionDstPoint(), dstPoint);

    RectI dirtyRegion { 1, 2, 3, 4 };
    properties.SetAttractionEffectCurrentDirtyRegion(dirtyRegion);
    EXPECT_EQ(properties.GetAttractionEffectCurrentDirtyRegion(), dirtyRegion);
}

/**
 * @tc.name: ShadowParams001
 * @tc.desc: test all shadow setters creating shadow lazily and reusing it, plus GetShadow
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ShadowParams001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetShadow().has_value());

    Color color = Color::FromArgbInt(0xFF000000);
    properties.SetShadowColor(color);
    properties.SetShadowColor(color);
    EXPECT_EQ(properties.GetShadow()->GetColor(), color);

    properties.SetShadowOffsetX(1.f);
    properties.SetShadowOffsetX(2.f);
    EXPECT_EQ(properties.GetShadow()->GetOffsetX(), 2.f);

    properties.SetShadowOffsetY(1.f);
    properties.SetShadowOffsetY(2.f);
    EXPECT_EQ(properties.GetShadow()->GetOffsetY(), 2.f);

    properties.SetShadowElevation(1.f);
    properties.SetShadowElevation(2.f);
    EXPECT_EQ(properties.GetShadow()->GetElevation(), 2.f);

    properties.SetShadowRadius(1.f);
    properties.SetShadowRadius(2.f);
    EXPECT_EQ(properties.GetShadow()->GetRadius(), 2.f);

    auto path = std::make_shared<RSPath>();
    properties.SetShadowPath(path);
    properties.SetShadowPath(path);
    EXPECT_EQ(properties.GetShadow()->GetPath(), path);

    properties.SetShadowMask(1);
    properties.SetShadowMask(2);
    EXPECT_EQ(properties.GetShadow()->GetMask(), 2);

    properties.SetShadowIsFilled(true);
    properties.SetShadowIsFilled(false);
    EXPECT_EQ(properties.GetShadow()->GetIsFilled(), false);

    properties.SetShadowColorStrategy(SHADOW_COLOR_STRATEGY::COLOR_STRATEGY_MAIN);
    properties.SetShadowColorStrategy(SHADOW_COLOR_STRATEGY::COLOR_STRATEGY_AVERAGE);
    EXPECT_EQ(properties.GetShadow()->GetColorStrategy(), SHADOW_COLOR_STRATEGY::COLOR_STRATEGY_AVERAGE);

    properties.SetShadowDisableSDFBlur(true);
    properties.SetShadowDisableSDFBlur(false);
    EXPECT_EQ(properties.GetShadow()->GetDisableSDFBlur(), false);
}

/**
 * @tc.name: ShadowValid001
 * @tc.desc: test IsShadowMaskValid and IsShadowValid branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ShadowValid001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.IsShadowMaskValid());
    EXPECT_FALSE(properties.IsShadowValid());

    // mask in valid range
    properties.SetShadowMask(SHADOW_MASK_STRATEGY::MASK_BLUR);
    EXPECT_TRUE(properties.IsShadowMaskValid());
    // mask out of valid range
    properties.SetShadowMask(SHADOW_MASK_STRATEGY::MASK_COLOR_BLUR + 1);
    EXPECT_FALSE(properties.IsShadowMaskValid());
    // mask none
    properties.SetShadowMask(SHADOW_MASK_STRATEGY::MASK_NONE);
    EXPECT_FALSE(properties.IsShadowMaskValid());

    // shadow invalid: radius -1 and elevation 0
    properties.SetShadowRadius(-1.f);
    EXPECT_FALSE(properties.IsShadowValid());
    // valid by radius
    properties.SetShadowRadius(1.f);
    EXPECT_TRUE(properties.IsShadowValid());
    // valid by elevation and non-zero alpha
    properties.SetShadowRadius(-1.f);
    properties.SetShadowElevation(5.f);
    properties.SetShadowColor(Color::FromArgbInt(0xFF000000));
    EXPECT_TRUE(properties.IsShadowValid());
}

/**
 * @tc.name: UseEffect001
 * @tc.desc: test SetUseEffect/GetUseEffect/SetUseEffectType/GetUseEffectType with clamp branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, UseEffect001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetUseEffect());
    EXPECT_EQ(properties.GetUseEffectType(), 0);

    properties.SetUseEffect(true);
    EXPECT_TRUE(properties.GetUseEffect());

    properties.SetUseEffectType(1);
    EXPECT_EQ(properties.GetUseEffectType(), 1);
    // clamp upper branch
    properties.SetUseEffectType(100);
    EXPECT_EQ(properties.GetUseEffectType(), static_cast<int>(UseEffectType::MAX));
    // clamp lower branch
    properties.SetUseEffectType(-1);
    EXPECT_EQ(properties.GetUseEffectType(), 0);
}

/**
 * @tc.name: NodesEffect001
 * @tc.desc: test Set/Get of needDrawBehindWindow, haveEffectRegion, useShadowBatching, useUnion, unionSpacing
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, NodesEffect001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetNeedDrawBehindWindow());
    EXPECT_FALSE(properties.GetHaveEffectRegion());
    EXPECT_FALSE(properties.GetUseShadowBatching());
    EXPECT_FALSE(properties.GetUseUnion());
    EXPECT_EQ(properties.GetUnionSpacing(), 0.f);

    properties.SetNeedDrawBehindWindow(true);
    properties.SetNeedDrawBehindWindow(false);
    EXPECT_FALSE(properties.GetNeedDrawBehindWindow());
    properties.SetNeedDrawBehindWindow(true);
    EXPECT_TRUE(properties.GetNeedDrawBehindWindow());

    properties.SetHaveEffectRegion(true);
    properties.SetHaveEffectRegion(false);
    EXPECT_FALSE(properties.GetHaveEffectRegion());
    properties.SetHaveEffectRegion(true);
    EXPECT_TRUE(properties.GetHaveEffectRegion());

    properties.SetUseShadowBatching(true);
    properties.SetUseShadowBatching(false);
    EXPECT_FALSE(properties.GetUseShadowBatching());
    properties.SetUseShadowBatching(true);
    EXPECT_TRUE(properties.GetUseShadowBatching());

    properties.SetUseUnion(true);
    properties.SetUseUnion(false);
    EXPECT_FALSE(properties.GetUseUnion());
    properties.SetUseUnion(true);
    EXPECT_TRUE(properties.GetUseUnion());

    properties.SetUnionSpacing(1.5f);
    EXPECT_EQ(properties.GetUnionSpacing(), 1.5f);
}

/**
 * @tc.name: ColorBlend001
 * @tc.desc: test SetColorBlendMode/GetColorBlendMode/SetColorBlendApplyType/GetColorBlendApplyType/
 *           SetColorBlend/GetColorBlend with clamp branches
 * @tc.type:FUNC
 * @tc.require:
 */
HWTEST_F(RSEffectPropertiesTest, ColorBlend001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_EQ(properties.GetColorBlendMode(), 0);
    EXPECT_EQ(properties.GetColorBlendApplyType(), 0);
    EXPECT_FALSE(properties.GetColorBlend().has_value());

    properties.SetColorBlendMode(5);
    EXPECT_EQ(properties.GetColorBlendMode(), 5);
    // clamp upper branch
    properties.SetColorBlendMode(1000);
    EXPECT_EQ(properties.GetColorBlendMode(), static_cast<int>(RSColorBlendMode::MAX));
    // clamp lower branch
    properties.SetColorBlendMode(-1);
    EXPECT_EQ(properties.GetColorBlendMode(), 0);

    properties.SetColorBlendApplyType(1);
    EXPECT_EQ(properties.GetColorBlendApplyType(), 1);
    // clamp upper branch
    properties.SetColorBlendApplyType(1000);
    EXPECT_EQ(properties.GetColorBlendApplyType(), static_cast<int>(RSColorBlendApplyType::MAX));
    // clamp lower branch
    properties.SetColorBlendApplyType(-1);
    EXPECT_EQ(properties.GetColorBlendApplyType(), 0);

    Color colorBlend = Color::FromArgbInt(0xFF0000FF);
    properties.SetColorBlend(colorBlend);
    EXPECT_EQ(properties.GetColorBlend(), colorBlend);
    properties.SetColorBlend(std::nullopt);
    EXPECT_FALSE(properties.GetColorBlend().has_value());
}

/**
 * @tc.name: SetShadowClipType001
 * @tc.desc: test SetShadowClipType lazily creates shadow_, sets clipType, and updates on existing shadow_
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, SetShadowClipType001, TestSize.Level1)
{
    RSEffectProperties properties;
    EXPECT_FALSE(properties.GetShadow().has_value());
    // lazily creates shadow_ and sets clipType
    properties.SetShadowClipType(ShadowClipType::BOUNDS_SHAPE);
    EXPECT_TRUE(properties.GetShadow().has_value());
    EXPECT_EQ(properties.GetShadow()->GetClipType(), ShadowClipType::BOUNDS_SHAPE);
    // update on existing shadow_ does not recreate it
    properties.SetShadowClipType(ShadowClipType::DEFAULT_SHAPE);
    EXPECT_EQ(properties.GetShadow()->GetClipType(), ShadowClipType::DEFAULT_SHAPE);
}

/**
 * @tc.name: IgnorePropertiesContentDirty001
 * @tc.desc: Test IgnorePropertiesContentDirty/SetIgnorePropertiesContentDirty getter and setter
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, IgnorePropertiesContentDirty001, TestSize.Level1)
{
    RSEffectProperties properties;
    // default false
    EXPECT_FALSE(properties.IgnorePropertiesContentDirty());
    properties.SetIgnorePropertiesContentDirty(false);
    EXPECT_FALSE(properties.IgnorePropertiesContentDirty());
    properties.SetIgnorePropertiesContentDirty(true);
    EXPECT_TRUE(properties.IgnorePropertiesContentDirty());
}

/**
 * @tc.name: GenerateForegroundFilter_ParticleAggregationCache001
 * @tc.desc: Test PARTICLE_AGGREGATION takes drawable path even when needGenFgFilterCache is true
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateForegroundFilter_ParticleAggregationCache001, TestSize.Level1)
{
    RSEffectProperties properties;
    properties.SetForegroundNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::PARTICLE_AGGREGATION));
    ForegroundFilterParams params;
    params.needGenFgFilterCache = true; // cache path disabled: this flag no longer routes to cache
    params.hdrUIBrightness = 1.0f; // avoid HDR branch so the NG filter branch is reached
    properties.GenerateForegroundFilter(params);
    // useCachePath is fixed to false: composed filter goes into foregroundFilter_,
    // foregroundFilterCache_ stays null, and ignorePropertiesContentDirty_ keeps false
    EXPECT_NE(properties.GetForegroundFilter(), nullptr);
    EXPECT_EQ(properties.GetForegroundFilterCache(), nullptr);
    EXPECT_FALSE(properties.IgnorePropertiesContentDirty());
}

/**
 * @tc.name: GenerateForegroundFilter_ParticleAggregationNoCache001
 * @tc.desc: Test PARTICLE_AGGREGATION foreground filter uses drawable path with default params
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateForegroundFilter_ParticleAggregationNoCache001, TestSize.Level1)
{
    RSEffectProperties properties;
    properties.SetForegroundNGFilter(RSNGRenderFilterBase::Create(RSNGEffectType::PARTICLE_AGGREGATION));
    ForegroundFilterParams params;
    params.needGenFgFilterCache = false; // drawable path, dirty stays default
    params.hdrUIBrightness = 1.0f;
    properties.GenerateForegroundFilter(params);
    // drawable path: composed filter in foregroundFilter_, cache null, no dirty suppression
    EXPECT_NE(properties.GetForegroundFilter(), nullptr);
    EXPECT_EQ(properties.GetForegroundFilterCache(), nullptr);
    EXPECT_FALSE(properties.IgnorePropertiesContentDirty());
}

/**
 * @tc.name: GenerateCoverageFilterWithoutFilter
 * @tc.desc: GenerateCoverageFilter clears the drawing filter when no NG filter is set.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterWithoutFilter, TestSize.Level1)
{
    RSEffectProperties properties;
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterWithValidPixelStretch
 * @tc.desc: GenerateCoverageFilter creates a drawing filter for a valid pixel stretch filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterWithValidPixelStretch, TestSize.Level1)
{
    RSEffectProperties properties;
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.SetCoverageNGFilter(filter);
    properties.GenerateCoverageFilter();
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterWithZeroPixelStretch
 * @tc.desc: GenerateCoverageFilter skips an all-zero pixel stretch filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterWithZeroPixelStretch, TestSize.Level1)
{
    RSEffectProperties properties;
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    properties.SetCoverageNGFilter(filter);
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterWithMixedSignPixelStretch
 * @tc.desc: GenerateCoverageFilter skips a mixed-sign pixel stretch filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterWithMixedSignPixelStretch, TestSize.Level1)
{
    RSEffectProperties properties;
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(5.f);
    filter->Setter<PixelStretchBottomRenderTag>(-5.f);
    properties.SetCoverageNGFilter(filter);
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterWithNonPixelStretchFilter
 * @tc.desc: GenerateCoverageFilter accepts any valid NG filter type.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterWithNonPixelStretchFilter, TestSize.Level1)
{
    RSEffectProperties properties;
    auto filter = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(filter, nullptr);
    filter->Setter<BlurRadiusXRenderTag>(10.f);
    properties.SetCoverageNGFilter(filter);
    properties.GenerateCoverageFilter();
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterAfterFilterRemoved
 * @tc.desc: GenerateCoverageFilter clears the drawing filter after the NG filter is removed.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterAfterFilterRemoved, TestSize.Level1)
{
    RSEffectProperties properties;
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.SetCoverageNGFilter(filter);
    properties.GenerateCoverageFilter();
    ASSERT_NE(properties.GetCoverageFilter(), nullptr);
    properties.SetCoverageNGFilter(nullptr);
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: GenerateCoverageFilterKeepsValidChainedTail
 * @tc.desc: Zero head stretch keeps a valid chained tail while clearing a solo zero stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterKeepsValidChainedTail, TestSize.Level1)
{
    RSEffectProperties properties;
    auto zeroHead = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    auto blurTail = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(zeroHead, nullptr);
    ASSERT_NE(blurTail, nullptr);
    blurTail->Setter<BlurRadiusXRenderTag>(10.f);
    zeroHead->nextEffect_ = blurTail;
    properties.SetCoverageNGFilter(zeroHead);
    properties.GenerateCoverageFilter();
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);

    zeroHead->nextEffect_ = nullptr;
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: PixelStretchDirtyRectBranches
 * @tc.desc: Verify RSEffectProperties::GetPixelStretchDirtyRect for solo, percent, chained, and zero-size branches.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, PixelStretchDirtyRectBranches, TestSize.Level1)
{
    RSEffectProperties properties;
    const RectI dirtyRect(10, 20, 100, 50);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), RectI());

    auto stretch = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(stretch, nullptr);
    stretch->Setter<PixelStretchLeftRenderTag>(5.f);
    stretch->Setter<PixelStretchTopRenderTag>(6.f);
    stretch->Setter<PixelStretchRightRenderTag>(7.f);
    stretch->Setter<PixelStretchBottomRenderTag>(8.f);
    properties.SetCoverageNGFilter(stretch);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), RectI(5, 14, 113, 65));

    stretch->nextEffect_ = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), RectI());

    stretch->nextEffect_ = nullptr;
    stretch->Setter<PixelStretchRightRenderTag>(-5.f);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), RectI());

    auto pct = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(pct, nullptr);
    pct->Setter<PixelStretchPercentLeftRenderTag>(0.1f);
    pct->Setter<PixelStretchPercentTopRenderTag>(0.2f);
    pct->Setter<PixelStretchPercentRightRenderTag>(0.1f);
    pct->Setter<PixelStretchPercentBottomRenderTag>(0.2f);
    properties.SetCoverageNGFilter(pct);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), RectI(0, 10, 121, 71));
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 0.f, 0.f), RectI());
}

/**
 * @tc.name: GenerateCoverageFilterSkipsNearZeroStretch
 * @tc.desc: GenerateCoverageFilter skips solo pixel stretches below 1e-5f.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, GenerateCoverageFilterSkipsNearZeroStretch, TestSize.Level1)
{
    RSEffectProperties properties;
    auto pxSmall = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(pxSmall, nullptr);
    pxSmall->Setter<PixelStretchRightRenderTag>(0.000005f);
    properties.SetCoverageNGFilter(pxSmall);
    properties.GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);

    auto pxValid = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(pxValid, nullptr);
    pxValid->Setter<PixelStretchRightRenderTag>(10.f);
    properties.SetCoverageNGFilter(pxValid);
    properties.GenerateCoverageFilter();
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
}

/**
 * @tc.name: PercentAndAbsoluteEquivalentStretchMatchAtRealBounds
 * @tc.desc: Equivalent percent and pixel stretches share coverage filter retention and dirty rect at real bounds.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, PercentAndAbsoluteEquivalentStretchMatchAtRealBounds, TestSize.Level1)
{
    constexpr float width = 1000.f;
    constexpr float height = 100.f;
    const RectI dirtyRect(0, 0, 1000, 100);
    RSEffectProperties properties;

    auto pctFilter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(pctFilter, nullptr);
    pctFilter->Setter<PixelStretchPercentRightRenderTag>(0.000005f);
    properties.SetCoverageNGFilter(pctFilter);
    properties.GenerateCoverageFilter(width, height);
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
    const RectI pctDirtyRect = properties.GetPixelStretchDirtyRect(dirtyRect, width, height);
    EXPECT_EQ(pctDirtyRect, RectI(0, 0, 1002, 101));

    auto absFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(absFilter, nullptr);
    absFilter->Setter<PixelStretchRightRenderTag>(0.005f);
    properties.SetCoverageNGFilter(absFilter);
    properties.GenerateCoverageFilter(width, height);
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, width, height), pctDirtyRect);

    auto tinyAbsFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(tinyAbsFilter, nullptr);
    tinyAbsFilter->Setter<PixelStretchRightRenderTag>(0.000005f);
    properties.SetCoverageNGFilter(tinyAbsFilter);
    properties.GenerateCoverageFilter(width, height);
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, width, height), RectI());

    properties.SetCoverageNGFilter(pctFilter);
    properties.GenerateCoverageFilter(1.f, height);
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 1.f, height), RectI());
}

static std::shared_ptr<RSNGRenderPixelStretchFilter> MakePixelStretchFilter(
    float left, float top, float right, float bottom)
{
    auto filter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    EXPECT_NE(filter, nullptr);
    filter->Setter<PixelStretchLeftRenderTag>(left);
    filter->Setter<PixelStretchTopRenderTag>(top);
    filter->Setter<PixelStretchRightRenderTag>(right);
    filter->Setter<PixelStretchBottomRenderTag>(bottom);
    return filter;
}

/**
 * @tc.name: PixelStretchPreservesOnePixelPadding
 * @tc.desc: Verify one-pixel padding is preserved at the float precision boundary.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, PixelStretchPreservesOnePixelPadding, TestSize.Level1)
{
    constexpr int size = 1 << 24;
    constexpr int side = 256;
    constexpr float stretch = static_cast<float>(size - side);

    RSEffectProperties properties;
    properties.SetCoverageNGFilter(
        MakePixelStretchFilter(0.f, 0.f, stretch, stretch));

    const RectI dirtyRect(0, 0, side, side);
    const auto result =
        properties.GetPixelStretchDirtyRect(dirtyRect, side, side);

    EXPECT_EQ(result.width_, size + 1);
    EXPECT_EQ(result.height_, size + 1);
}

/**
 * @tc.name: PixelStretchDirtyRectOverflowGuards
 * @tc.desc: Verify RSEffectProperties::GetPixelStretchDirtyRect guards: non-finite scaledBounds and
 *           each SAFE_INT boundary condition.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, PixelStretchDirtyRectOverflowGuards, TestSize.Level1)
{
    // Sums above FLT_MAX overflow to +inf while each band itself stays finite.
    constexpr float hugeBand = 3e38f;
    const RectI dirtyRect(10, 20, 100, 50);

    // Non-finite scaledBounds: width_ = 100 + 3e38 + 3e38 overflows to inf, IsValid() fails -> dirtyRect.
    RSEffectProperties properties;
    properties.SetCoverageNGFilter(MakePixelStretchFilter(hugeBand, 0.f, hugeBand, 0.f));
    EXPECT_EQ(properties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), dirtyRect);

    // Each SAFE_INT boundary condition triggers on its own with all preceding conditions false.
    const std::vector<Vector4f> safeIntStretchCases = {
        Vector4f(hugeBand, 0.f, 0.f, 0.f),   // left < SAFE_INT_MIN
        Vector4f(-hugeBand, 0.f, 0.f, 0.f),  // left > SAFE_INT_MAX
        Vector4f(0.f, hugeBand, 0.f, 0.f),   // top < SAFE_INT_MIN
        Vector4f(0.f, -hugeBand, 0.f, 0.f),  // top > SAFE_INT_MAX
        Vector4f(0.f, 0.f, -hugeBand, 0.f),  // width < SAFE_INT_MIN
        Vector4f(0.f, 0.f, hugeBand, 0.f),   // width > SAFE_INT_MAX
        Vector4f(0.f, 0.f, 0.f, -hugeBand),  // height < SAFE_INT_MIN
        Vector4f(0.f, 0.f, 0.f, hugeBand),   // height > SAFE_INT_MAX
    };
    for (const auto& stretch : safeIntStretchCases) {
        RSEffectProperties loopProperties;
        loopProperties.SetCoverageNGFilter(MakePixelStretchFilter(stretch.x_, stretch.y_, stretch.z_, stretch.w_));
        EXPECT_EQ(loopProperties.GetPixelStretchDirtyRect(dirtyRect, 100.f, 50.f), dirtyRect);
    }
}

/**
 * @tc.name: PixelStretchDirtyRectScaledIBoundsOverflowGuards
 * @tc.desc: Verify RSEffectProperties::GetPixelStretchDirtyRect guards: scaledIBounds out-of-range sums
 *           and merged rect width/height overflow.
 * @tc.type: FUNC
 */
HWTEST_F(RSEffectPropertiesTest, PixelStretchDirtyRectScaledIBoundsOverflowGuards, TestSize.Level1)
{
    constexpr int32_t crossIntMaxStretch = 48000000;
    // scaledIBounds left/top plus width/height sums leave the int range while scaledBounds stays inside it.
    const std::vector<std::pair<RectI, Vector4f>> scaledIBoundsCases = {
        { RectI(-2100000000, 0, 100, 50), Vector4f(0.f, 0.f, -crossIntMaxStretch, 0.f) },   // left+width < min
        { RectI(2100000000, 0, 100, 50), Vector4f(0.f, 0.f, crossIntMaxStretch, 0.f) },     // left+width > max
        { RectI(0, -2100000000, 100, 50), Vector4f(0.f, 0.f, 0.f, -crossIntMaxStretch) },   // top+height < min
        { RectI(0, 2100000000, 100, 50), Vector4f(0.f, 0.f, 0.f, crossIntMaxStretch) },     // top+height > max
    };
    for (const auto& [rect, stretch] : scaledIBoundsCases) {
        RSEffectProperties properties;
        properties.SetCoverageNGFilter(MakePixelStretchFilter(stretch.x_, stretch.y_, stretch.z_, stretch.w_));
        EXPECT_EQ(properties.GetPixelStretchDirtyRect(rect, 100.f, 50.f), rect);
    }

    // Merged rect width exceeds int max: dirtyRect spans 2147483647 from -1e9, stretch shifts
    // scaledIBounds right so the union reaches 2147483648.
    {
        RSEffectProperties properties;
        properties.SetCoverageNGFilter(MakePixelStretchFilter(-2000000000.f, 0.f, 0.f, 0.f));
        const RectI wideRect(-1000000000, 0, 2147483647, 50);
        EXPECT_EQ(properties.GetPixelStretchDirtyRect(wideRect, 100.f, 50.f), wideRect);
    }

    // Merged rect height exceeds int max: same construction along the vertical axis.
    {
        RSEffectProperties properties;
        properties.SetCoverageNGFilter(MakePixelStretchFilter(0.f, -2000000000.f, 0.f, 0.f));
        const RectI tallRect(0, -1000000000, 50, 2147483647);
        EXPECT_EQ(properties.GetPixelStretchDirtyRect(tallRect, 100.f, 50.f), tallRect);
    }
}
} // namespace Rosen
} // namespace OHOS
