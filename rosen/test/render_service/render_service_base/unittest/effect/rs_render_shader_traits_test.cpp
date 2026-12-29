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

#include "gtest/gtest.h"

#include "effect/rs_render_shader_base.h"
#include "effect/rs_render_shader_traits.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS::Rosen {

class RSNGRenderShaderTraitsTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};
void RSNGRenderShaderTraitsTest::SetUpTestCase() {}
void RSNGRenderShaderTraitsTest::TearDownTestCase() {}
void RSNGRenderShaderTraitsTest::SetUp() {}
void RSNGRenderShaderTraitsTest::TearDown() {}

/**
 * @tc.name: IsParamsValid_NullShader
 * @tc.desc: Verify IsParamsValid returns false when shader is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_NullShader, TestSize.Level1)
{
    std::shared_ptr<const RSNGRenderShaderBase> shader = nullptr;
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_IlluminatedTypeNone
 * @tc.desc: Verify IsParamsValid returns false when illuminatedType is NONE
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_IlluminatedTypeNone, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::NONE));
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_IlluminatedTypeInvalid
 * @tc.desc: Verify IsParamsValid returns false when illuminatedType is INVALID
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_IlluminatedTypeInvalid, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::INVALID));
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_PositionsEmpty
 * @tc.desc: Verify IsParamsValid returns false when positions is empty
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_PositionsEmpty, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::BORDER));
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_SizeMismatchColors
 * @tc.desc: Verify IsParamsValid returns false when positions.size() != colors.size()
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_SizeMismatchColors, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::BORDER));
    std::vector<Vector4f> positions { { 1.0f, 0.0f, 0.0f, 1.0f } };
    std::vector<Vector4f> colors { { 1.0f, 1.0f, 1.0f, 1.0f }, { 0.0f, 0.0f, 0.0f, 1.0f } };
    pointLight->Setter<PointLightLightPositionsRenderTag>(positions);
    pointLight->Setter<PointLightLightColorsRenderTag>(colors);
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_SizeMismatchIntensities
 * @tc.desc: Verify IsParamsValid returns false when positions.size() != intensities.size()
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_SizeMismatchIntensities, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::BORDER));
    std::vector<Vector4f> positions { { 1.0f, 0.0f, 0.0f, 1.0f } };
    std::vector<Vector4f> colors { { 1.0f, 1.0f, 1.0f, 1.0f } };
    std::vector<float> intensities { 1.0f, 2.0f };
    pointLight->Setter<PointLightLightPositionsRenderTag>(positions);
    pointLight->Setter<PointLightLightColorsRenderTag>(colors);
    pointLight->Setter<PointLightLightIntensitiesRenderTag>(intensities);
    EXPECT_FALSE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

/**
 * @tc.name: IsParamsValid_AllValid
 * @tc.desc: Verify IsParamsValid returns true when all parameters are valid and sizes match
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderTraitsTest, IsParamsValid_AllValid, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::POINT_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto pointLight = std::static_pointer_cast<RSNGRenderPointLight>(shader);
    pointLight->Setter<PointLightIlluminatedTypeRenderTag>(
        static_cast<int>(IlluminatedType::BORDER));
    std::vector<Vector4f> positions { { 1.0f, 0.0f, 0.0f, 1.0f } };
    std::vector<Vector4f> colors { { 1.0f, 1.0f, 1.0f, 1.0f } };
    std::vector<float> intensities { 1.0f };
    pointLight->Setter<PointLightLightPositionsRenderTag>(positions);
    pointLight->Setter<PointLightLightColorsRenderTag>(colors);
    pointLight->Setter<PointLightLightIntensitiesRenderTag>(intensities);
    EXPECT_TRUE(RSNGRenderShaderTraits<RSNGEffectType::POINT_LIGHT>::IsParamsValid(shader));
}

} // namespace OHOS::Rosen
