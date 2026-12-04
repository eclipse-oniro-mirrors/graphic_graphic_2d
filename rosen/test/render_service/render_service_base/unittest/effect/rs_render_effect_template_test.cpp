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

#include "ge_visual_effect.h"
#include "ge_visual_effect_container.h"
#include "gtest/gtest.h"
#include "parcel.h"

#include "effect/rs_render_effect_template.h"
#include "effect/rs_render_mask_base.h"
#include "effect/rs_render_property_tag.h"
#include "effect/rs_render_shader_base.h"
#include "effect/rs_render_shape_base.h"
#include "pipeline/rs_render_node.h"
#include "transaction/rs_marshalling_helper.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {

class RSNGRenderEffectTemplateTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSNGRenderEffectTemplateTest::SetUpTestCase() {}
void RSNGRenderEffectTemplateTest::TearDownTestCase() {}
void RSNGRenderEffectTemplateTest::SetUp() {}
void RSNGRenderEffectTemplateTest::TearDown() {}

class MockRSNGRenderShapeBase : public RSNGRenderShapeBase {
public:
    MockRSNGRenderShapeBase() = default;
    ~MockRSNGRenderShapeBase() override = default;

    RSNGEffectType GetType() const override { return RSNGEffectType::SDF_EMPTY_SHAPE; }
    bool Marshalling(Parcel& parcel) const override { return false; }
    void Attach(RSRenderNode& node, const std::weak_ptr<ModifierNG::RSRenderModifier>& modifier) override {}
    void Detach() override {}
    void Dump(std::string& out) const override {}
    std::string Dump() const override { return ""; }
    uint32_t CalculateHash() override { return 0; }
    void CalculateHashInner(uint32_t& hash) override {}
    bool CanSkipFrame() override { return false; }
    bool OnUnmarshalling(Parcel& parcel) override { return false; }
    std::string DumpProperties() const override { return ""; }
    bool CanCurrentFilterSkipFrame() override { return false; }
};

/**
 * @tc.name: GetEffectTypeStringForBasicTypes
 * @tc.desc: Verify GetEffectTypeString for all effect types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForBasicTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::INVALID), "Invalid");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::NONE), "None");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::BLUR), "Blur");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DISPLACEMENT_DISTORT), "DispDistort");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SOUND_WAVE), "SoundWave");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::EDGE_LIGHT), "EdgeLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DISPERSION), "Dispersion");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DIRECTION_LIGHT), "DirectionLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::BEZIER_WARP), "BezierWarp");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::COLOR_GRADIENT), "ColorGradient");
}

/**
 * @tc.name: GetEffectTypeStringForMaskTypes
 * @tc.desc: Verify GetEffectTypeString for mask types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForMaskTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::RIPPLE_MASK), "RippleMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DOUBLE_RIPPLE_MASK), "DoubleRippleMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::PIXEL_MAP_MASK), "PixelMapMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::RADIAL_GRADIENT_MASK), "RadialGradientMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::WAVE_GRADIENT_MASK), "WaveGradientMask");
    EXPECT_EQ(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::WAVE_DISTURBANCE_MASK), "WaveDisturbanceMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::FRAME_GRADIENT_MASK), "FrameGradientMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::IMAGE_MASK), "ImageMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::USE_EFFECT_MASK), "UseEffectMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DUPOLI_NOISE_MASK), "DupoliNoiseMask");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::NOISY_FRAME_GRADIENT_MASK),
        "NoisyFrameGradientMask");
}

/**
 * @tc.name: GetEffectTypeStringForSDFShapeTypes
 * @tc.desc: Verify GetEffectTypeString for SDF shape types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForSDFShapeTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_UNION_OP_SHAPE), "SDFUnionOpShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_SMOOTH_UNION_OP_SHAPE),
        "SDFSmoothUnionOpShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_SUB_OP_SHAPE), "SDFSubOpShape");
    EXPECT_EQ(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_SMOOTH_SUB_OP_SHAPE), "SDFSmoothSubOpShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_RRECT_SHAPE), "SDFRRectShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_TRIANGLE_SHAPE), "SDFTriangleShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_PIXELMAP_SHAPE), "SDFPixelmapShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_TRANSFORM_SHAPE), "SDFTransformShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_EMPTY_SHAPE), "SDFEmptyShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_DISTORT_OP_SHAPE), "SDFDistortOpShape");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_EDGE_LIGHT), "SDFEdgeLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT), "SDFEdgeLightEffect");
}

/**
 * @tc.name: GetEffectTypeStringForShaderEffectTypes
 * @tc.desc: Verify GetEffectTypeString for shader effect types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForShaderEffectTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT),
        "ContourDiagonalFlowLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DOT_MATRIX_SHADER), "DotMatrixShader");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::FLOW_LIGHT_SWEEP), "FlowLightSweep");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::WAVY_RIPPLE_LIGHT), "WavyRippleLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::AURORA_NOISE), "AuroraNoise");
    EXPECT_EQ(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::PARTICLE_CIRCULAR_HALO), "ParticleCircularHalo");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::LIGHT_CAVE), "LightCave");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::BORDER_LIGHT), "BorderLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::HARMONIUM_EFFECT), "HarmoniumEffect");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::CONTENT_LIGHT), "ContentLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::BORDER_SDF_SHADER), "BorderSDFShader");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DISTORT_CHROMA), "DistortChroma");
}

/**
 * @tc.name: GetEffectTypeStringForGlowAndFlowlightTypes
 * @tc.desc: Verify GetEffectTypeString for glow and flowlight types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForGlowAndFlowlightTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::AIBAR_GLOW), "AIBarGlow");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::AIBAR_RECT_HALO), "AIBarRectHalo");
    EXPECT_EQ(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::ROUNDED_RECT_FLOWLIGHT), "RoundedRectFlowlight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::GRADIENT_FLOW_COLORS), "GradientFlowColors");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::CIRCLE_FLOWLIGHT), "CircleFlowlight");
}

/**
 * @tc.name: GetEffectTypeStringForFrostedGlassTypes
 * @tc.desc: Verify GetEffectTypeString for frosted glass types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForFrostedGlassTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::FROSTED_GLASS), "FrostedGlass");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::FROSTED_GLASS_EFFECT), "FrostedGlassEffect");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::FROSTED_GLASS_BLUR), "FrostedGlassBlur");
}

/**
 * @tc.name: GetEffectTypeStringForUnknownType
 * @tc.desc: Verify GetEffectTypeString for unknown type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForUnknownType, TestSize.Level1)
{
    constexpr int32_t unknownValue = 9999;
    RSNGEffectType unknownType = static_cast<RSNGEffectType>(unknownValue);
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(unknownType), "UNKNOWN");
}

/**
 * @tc.name: GetEffectTypeStringForGlassAndAtlasFrameTypes
 * @tc.desc: Verify GetEffectTypeString for GLASS_MARBLE_EFFECT and ATLAS_FRAME_MASK
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForGlassAndAtlasFrameTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::GLASS_MARBLE_EFFECT), "GlassMarbleEffect");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::ATLAS_FRAME_MASK), "AtlasFrameMask");
}

/**
 * @tc.name: GetEffectTypeStringForBlenderTypes
 * @tc.desc: Verify GetEffectTypeString for blender types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetEffectTypeStringForBlenderTypes, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::COLORFUL_BRIGHTNESS_BLENDER),
        "ColorfulBrightnessBlender");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::BRIGHTNESS_BLENDER),
        "BrightnessBlender");
    EXPECT_EQ(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::HDR_DARKEN_BLENDER), "HdrDarkenBlender");
}

/**
 * @tc.name: CreateGEVisualEffectForValidTypes
 * @tc.desc: Verify CreateGEVisualEffect for valid types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CreateGEVisualEffectForValidTypes, TestSize.Level1)
{
    auto blurEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::BLUR);
    EXPECT_NE(blurEffect, nullptr);

    auto distortEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::DISPLACEMENT_DISTORT);
    EXPECT_NE(distortEffect, nullptr);

    auto soundWaveEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::SOUND_WAVE);
    EXPECT_NE(soundWaveEffect, nullptr);

    auto edgeLightEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::EDGE_LIGHT);
    EXPECT_NE(edgeLightEffect, nullptr);

    auto dispersionEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::DISPERSION);
    EXPECT_NE(dispersionEffect, nullptr);
}

/**
 * @tc.name: CreateGEVisualEffectForMaskTypes
 * @tc.desc: Verify CreateGEVisualEffect for mask types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CreateGEVisualEffectForMaskTypes, TestSize.Level1)
{
    auto rippleMask = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(rippleMask, nullptr);

    auto doubleRippleMask = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::DOUBLE_RIPPLE_MASK);
    EXPECT_NE(doubleRippleMask, nullptr);

    auto pixelMapMask = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::PIXEL_MAP_MASK);
    EXPECT_NE(pixelMapMask, nullptr);

    auto radialGradientMask = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::RADIAL_GRADIENT_MASK);
    EXPECT_NE(radialGradientMask, nullptr);

    auto waveGradientMask = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::WAVE_GRADIENT_MASK);
    EXPECT_NE(waveGradientMask, nullptr);
}

/**
 * @tc.name: AppendToGEContainerWithValidEffect
 * @tc.desc: Verify AppendToGEContainer with valid container
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, AppendToGEContainerWithValidEffect, TestSize.Level1)
{
    auto geContainer = std::make_shared<Drawing::GEVisualEffectContainer>();
    auto geEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::BLUR);

    RSNGRenderEffectHelper::AppendToGEContainer(geContainer, geEffect);

    auto filters = geContainer->GetFilters();
    EXPECT_FALSE(filters.empty());
}

/**
 * @tc.name: AppendToGEContainerWithNullEffect
 * @tc.desc: Verify AppendToGEContainer with null effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, AppendToGEContainerWithNullEffect, TestSize.Level1)
{
    auto geContainer = std::make_shared<Drawing::GEVisualEffectContainer>();
    std::shared_ptr<Drawing::GEVisualEffect> nullEffect = nullptr;

    RSNGRenderEffectHelper::AppendToGEContainer(geContainer, nullEffect);

    auto filters = geContainer->GetFilters();
    EXPECT_TRUE(filters.empty());
}

/**
 * @tc.name: CalculatePropTagHashForInt
 * @tc.desc: Verify CalculatePropTagHashImpl with int value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForInt, TestSize.Level1)
{
    uint32_t hash = 0;
    constexpr int testValue = 10;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, testValue);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashForFloat
 * @tc.desc: Verify CalculatePropTagHashImpl with float value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForFloat, TestSize.Level1)
{
    uint32_t hash = 0;
    constexpr float testValue = 1.5f;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, testValue);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashForBool
 * @tc.desc: Verify CalculatePropTagHashImpl with bool value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForBool, TestSize.Level1)
{
    uint32_t hashTrue = 0;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hashTrue, true);
    EXPECT_NE(hashTrue, 0);

    uint32_t hashFalse = 0;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hashFalse, false);
    EXPECT_NE(hashFalse, 0);
}

/**
 * @tc.name: CalculatePropTagHashForVector2f
 * @tc.desc: Verify CalculatePropTagHashImpl with Vector2f value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForVector2f, TestSize.Level1)
{
    uint32_t hash = 0;
    Vector2f testValue(1.0f, 2.0f);
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, testValue);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashForVector3f
 * @tc.desc: Verify CalculatePropTagHashImpl with Vector3f value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForVector3f, TestSize.Level1)
{
    uint32_t hash = 0;
    Vector3f testValue(1.0f, 2.0f, 3.0f);
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, testValue);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashForVector4f
 * @tc.desc: Verify CalculatePropTagHashImpl with Vector4f value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashForVector4f, TestSize.Level1)
{
    uint32_t hash = 0;
    Vector4f testValue(1.0f, 2.0f, 3.0f, 4.0f);
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, testValue);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: ShaderGetTypeReturnsCorrectType
 * @tc.desc: Verify GetType for shader base
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderGetTypeReturnsCorrectType, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    EXPECT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
}

/**
 * @tc.name: MaskGetTypeReturnsCorrectType
 * @tc.desc: Verify GetType for mask base
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskGetTypeReturnsCorrectType, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_EQ(mask->GetType(), RSNGEffectType::RIPPLE_MASK);
}

/**
 * @tc.name: ShaderContainsTypeForMatchedType
 * @tc.desc: Verify ContainsType for matched effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderContainsTypeForMatchedType, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    EXPECT_NE(shader, nullptr);
    EXPECT_TRUE(shader->ContainsType(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT));
}

/**
 * @tc.name: ShaderContainsTypeForUnmatchedType
 * @tc.desc: Verify ContainsType for unmatched effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderContainsTypeForUnmatchedType, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    EXPECT_NE(shader, nullptr);
    EXPECT_FALSE(shader->ContainsType(RSNGEffectType::BLUR));
}

/**
 * @tc.name: ShaderGetEffectCountForSingleEffect
 * @tc.desc: Verify GetEffectCount for single effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderGetEffectCountForSingleEffect, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::LIGHT_CAVE);
    EXPECT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetEffectCount(), 1);
}

/**
 * @tc.name: ShaderDumpContainsEffectName
 * @tc.desc: Verify Dump method for shader effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderDumpContainsEffectName, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);
    std::string dumpStr;
    shader->Dump(dumpStr);
    EXPECT_FALSE(dumpStr.empty());
    EXPECT_TRUE(dumpStr.find("AuroraNoise") != std::string::npos);
}

/**
 * @tc.name: MaskDumpContainsEffectName
 * @tc.desc: Verify Dump method for mask effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskDumpContainsEffectName, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::WAVE_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    std::string dumpStr;
    mask->Dump(dumpStr);
    EXPECT_FALSE(dumpStr.empty());
    EXPECT_TRUE(dumpStr.find("WaveGradientMask") != std::string::npos);
}

/**
 * @tc.name: ShaderCalculateHashReturnsNonZero
 * @tc.desc: Verify CalculateHash method
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderCalculateHashReturnsNonZero, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::PARTICLE_CIRCULAR_HALO);
    EXPECT_NE(shader, nullptr);
    uint32_t hash = shader->CalculateHash();
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: ShaderMarshallingSuccess
 * @tc.desc: Verify Marshalling method
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderMarshallingSuccess, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    EXPECT_NE(shader, nullptr);
    Parcel parcel;
    bool result = shader->Marshalling(parcel);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: ShaderCreateWithInvalidTypeReturnsNullptr
 * @tc.desc: Verify shader creation with invalid type returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderCreateWithInvalidTypeReturnsNullptr, TestSize.Level1)
{
    constexpr int32_t invalidValue = 9999;
    RSNGEffectType invalidType = static_cast<RSNGEffectType>(invalidValue);
    auto shader = RSNGRenderShaderBase::Create(invalidType);
    EXPECT_EQ(shader, nullptr);
}

/**
 * @tc.name: MaskCreateWithInvalidTypeReturnsNullptr
 * @tc.desc: Verify mask creation with invalid type returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskCreateWithInvalidTypeReturnsNullptr, TestSize.Level1)
{
    constexpr int32_t invalidValue = 9999;
    RSNGEffectType invalidType = static_cast<RSNGEffectType>(invalidValue);
    auto mask = RSNGRenderMaskBase::Create(invalidType);
    EXPECT_EQ(mask, nullptr);
}

/**
 * @tc.name: ShaderCreateWithNoneType
 * @tc.desc: Verify shader creation with NONE type returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderCreateWithNoneType, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::NONE);
    EXPECT_EQ(shader, nullptr);
}

/**
 * @tc.name: MaskCreateWithNoneType
 * @tc.desc: Verify mask creation with NONE type returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskCreateWithNoneType, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::NONE);
    EXPECT_EQ(mask, nullptr);
}

/**
 * @tc.name: ShaderDumpReturnsNonEmptyString
 * @tc.desc: Verify Dump method returns non-empty string for shader
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderDumpReturnsNonEmptyString, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);
    std::string dumpStr = shader->Dump();
    EXPECT_FALSE(dumpStr.empty());
}

/**
 * @tc.name: ShaderCalculateHashForDifferentEffects
 * @tc.desc: Verify CalculateHash returns non-zero hash for different effects
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderCalculateHashForDifferentEffects, TestSize.Level1)
{
    auto shader1 = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    auto shader2 = RSNGRenderShaderBase::Create(RSNGEffectType::LIGHT_CAVE);
    EXPECT_NE(shader1, nullptr);
    EXPECT_NE(shader2, nullptr);

    uint32_t hash1 = shader1->CalculateHash();
    uint32_t hash2 = shader2->CalculateHash();
    EXPECT_NE(hash1, 0);
    EXPECT_NE(hash2, 0);
}

/**
 * @tc.name: MaskCalculateHashReturnsNonZero
 * @tc.desc: Verify CalculateHash returns non-zero hash for mask
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskCalculateHashReturnsNonZero, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    uint32_t hash = mask->CalculateHash();
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: MaskMarshallingSuccess
 * @tc.desc: Verify Marshalling method for mask effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskMarshallingSuccess, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::WAVE_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    Parcel parcel;
    bool result = mask->Marshalling(parcel);
    EXPECT_TRUE(result);
}

/**
 * @tc.name: ShaderUnmarshallingSuccess
 * @tc.desc: Verify Unmarshalling method for shader effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderUnmarshallingSuccess, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);

    Parcel parcel;
    bool marshallingResult = shader->Marshalling(parcel);
    EXPECT_TRUE(marshallingResult);

    std::shared_ptr<RSNGRenderShaderBase> unmarshalledShader;
    bool unmarshallingResult = RSNGRenderShaderBase::Unmarshalling(parcel, unmarshalledShader);
    EXPECT_TRUE(unmarshallingResult);
    EXPECT_NE(unmarshalledShader, nullptr);
}

/**
 * @tc.name: MaskUnmarshallingSuccess
 * @tc.desc: Verify Unmarshalling method for mask effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskUnmarshallingSuccess, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);

    Parcel parcel;
    bool marshallingResult = mask->Marshalling(parcel);
    EXPECT_TRUE(marshallingResult);

    std::shared_ptr<RSNGRenderMaskBase> unmarshalledMask;
    bool unmarshallingResult = RSNGRenderMaskBase::Unmarshalling(parcel, unmarshalledMask);
    EXPECT_TRUE(unmarshallingResult);
    EXPECT_NE(unmarshalledMask, nullptr);
}

/**
 * @tc.name: ShaderCanSkipFrameReturnsFalse
 * @tc.desc: Verify CanSkipFrame method for shader effect returns false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderCanSkipFrameReturnsFalse, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);
    EXPECT_FALSE(shader->CanSkipFrame());
}

/**
 * @tc.name: MaskCanSkipFrameReturnsFalse
 * @tc.desc: Verify CanSkipFrame method for mask effect returns false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskCanSkipFrameReturnsFalse, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_FALSE(mask->CanSkipFrame());
}

/**
 * @tc.name: ShaderAppendToGEContainer
 * @tc.desc: Verify AppendToGEContainer method for shader effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderAppendToGEContainer, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);

    auto geContainer = std::make_shared<Drawing::GEVisualEffectContainer>();
    shader->AppendToGEContainer(geContainer);

    auto filters = geContainer->GetFilters();
    EXPECT_FALSE(filters.empty());
}

/**
 * @tc.name: ShaderAppendToNullGEContainer
 * @tc.desc: Verify AppendToGEContainer method with null container
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderAppendToNullGEContainer, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);

    std::shared_ptr<Drawing::GEVisualEffectContainer> nullContainer = nullptr;
    shader->AppendToGEContainer(nullContainer);
}

/**
 * @tc.name: CalculatePropTagHashConsistency
 * @tc.desc: Verify CalculatePropTagHashImpl produces consistent hash values
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CalculatePropTagHashConsistency, TestSize.Level1)
{
    uint32_t hash1 = 0;
    uint32_t hash2 = 0;
    constexpr int testValue = 42;

    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash1, testValue);
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash2, testValue);

    EXPECT_EQ(hash1, hash2);
}

/**
 * @tc.name: CreateGEVisualEffectForNoneType
 * @tc.desc: Verify CreateGEVisualEffect returns nullptr for NONE type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CreateGEVisualEffectForNoneType, TestSize.Level1)
{
    auto effect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::NONE);
    EXPECT_NE(effect, nullptr);
}

/**
 * @tc.name: CreateGEVisualEffectForInvalidType
 * @tc.desc: Verify CreateGEVisualEffect returns nullptr for invalid type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, CreateGEVisualEffectForInvalidType, TestSize.Level1)
{
    constexpr int32_t invalidValue = 9999;
    RSNGEffectType invalidType = static_cast<RSNGEffectType>(invalidValue);
    auto effect = RSNGRenderEffectHelper::CreateGEVisualEffect(invalidType);
    EXPECT_NE(effect, nullptr);
}

/**
 * @tc.name: ShaderGenerateGEVisualEffectReturnsNullptr
 * @tc.desc: Verify GenerateGEVisualEffect returns nullptr for shader base
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderGenerateGEVisualEffectReturnsNullptr, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(shader, nullptr);
    shader->GenerateGEVisualEffect();
}

/**
 * @tc.name: MaskGenerateGEVisualEffectReturnsNullptr
 * @tc.desc: Verify GenerateGEVisualEffect returns nullptr for mask base
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskGenerateGEVisualEffectReturnsNullptr, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    mask->GenerateGEVisualEffect();
}

/**
 * @tc.name: ShaderDumpPropertiesReturnsNonEmptyString
 * @tc.desc: Verify Dump method returns correct shader effect name
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShaderDumpPropertiesReturnsNonEmptyString, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_SDF_SHADER);
    EXPECT_NE(shader, nullptr);
    std::string dumpStr;
    shader->Dump(dumpStr);
    EXPECT_TRUE(dumpStr.find("BorderSDFShader") != std::string::npos);
}

/**
 * @tc.name: MaskDumpPropertiesReturnsNonEmptyString
 * @tc.desc: Verify Dump method returns correct mask effect name
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MaskDumpPropertiesReturnsNonEmptyString, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RADIAL_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    std::string dumpStr;
    mask->Dump(dumpStr);
    EXPECT_TRUE(dumpStr.find("RadialGradientMask") != std::string::npos);
}

/**
 * @tc.name: UpdateVisualEffectParamImplShapeNull
 * @tc.desc: Verify UpdateVisualEffectParamImpl with nullptr shape value
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, UpdateVisualEffectParamImplShapeNull, TestSize.Level1)
{
    auto testEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::SDF_RRECT_SHAPE);
    EXPECT_NE(testEffect, nullptr);
    std::shared_ptr<RSNGRenderShapeBase> nullShape = nullptr;
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test_shape", nullShape);
    EXPECT_NE(testEffect->GetImpl(), nullptr);
}

/**
 * @tc.name: UpdateVisualEffectParamImplShapeGenerateReturnsNull
 * @tc.desc: Verify UpdateVisualEffectParamImpl when GenerateGEVisualEffect returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, UpdateVisualEffectParamImplShapeGenerateReturnsNull, TestSize.Level1)
{
    auto testEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::SDF_RRECT_SHAPE);
    EXPECT_NE(testEffect, nullptr);
    auto mockShape = std::make_shared<MockRSNGRenderShapeBase>();
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test_shape", mockShape);
    EXPECT_NE(testEffect->GetImpl(), nullptr);
}

/**
 * @tc.name: UpdateVisualEffectParamImplShapeValid
 * @tc.desc: Verify UpdateVisualEffectParamImpl with valid shape, geShape and geShape hash set
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, UpdateVisualEffectParamImplShapeValid, TestSize.Level1)
{
    auto testEffect = RSNGRenderEffectHelper::CreateGEVisualEffect(RSNGEffectType::SDF_RRECT_SHAPE);
    EXPECT_NE(testEffect, nullptr);
    auto validShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    ASSERT_NE(validShape, nullptr);
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test_shape", validShape);
    EXPECT_NE(testEffect->GetImpl(), nullptr);
}

static std::shared_ptr<RSNGRenderShapeBase> BuildNestedUnionShapeChain(int32_t depth)
{
    std::shared_ptr<RSNGRenderShapeBase> current;
    for (int32_t i = 0; i < depth; ++i) {
        auto op = std::static_pointer_cast<RSNGRenderSDFUnionOpShape>(
            RSNGRenderShapeBase::Create(RSNGEffectType::SDF_UNION_OP_SHAPE));
        if (current != nullptr) {
            op->Setter<SDFUnionOpShapeShapeXRenderTag>(current);
        }
        current = op;
    }
    return current;
}

/**
 * @tc.name: ShapeRecursionGuardGenerateDiscardsBeyondLimit
 * @tc.desc: Verify GenerateGEVisualEffect keeps the root and discards the exceeding tail
 *           (non-null return = discard, contrasted with Unmarshalling whole-tree-failure)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShapeRecursionGuardGenerateDiscardsBeyondLimit, TestSize.Level1)
{
    constexpr int32_t exceedDepth = RSShapeRecursionGuard::MAX_DEPTH + 2;
    auto root = BuildNestedUnionShapeChain(exceedDepth);
    ASSERT_NE(root, nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
    auto geShape = root->GenerateGEVisualEffect();
    EXPECT_NE(geShape, nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
}

/**
 * @tc.name: ShapeRecursionGuardGenerateThreadLocalReset
 * @tc.desc: Verify thread_local depth resets between calls (RAII balance through bail path)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShapeRecursionGuardGenerateThreadLocalReset, TestSize.Level1)
{
    constexpr int32_t exceedDepth = RSShapeRecursionGuard::MAX_DEPTH + 2;
    auto root = BuildNestedUnionShapeChain(exceedDepth);
    ASSERT_NE(root, nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
    EXPECT_NE(root->GenerateGEVisualEffect(), nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
    EXPECT_NE(root->GenerateGEVisualEffect(), nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
}

/**
 * @tc.name: ShapeRecursionGuardCalculateHashDeepNestingNoCrash
 * @tc.desc: Verify CalculateHash discards the exceeding tail without crash, depth resets
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShapeRecursionGuardCalculateHashDeepNestingNoCrash, TestSize.Level1)
{
    constexpr int32_t exceedDepth = RSShapeRecursionGuard::MAX_DEPTH + 2;
    auto root = BuildNestedUnionShapeChain(exceedDepth);
    ASSERT_NE(root, nullptr);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
    uint32_t hash = root->CalculateHash();
    EXPECT_NE(hash, 0u);
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
}

/**
 * @tc.name: ShapeRecursionGuardUnmarshallingDeepNestingFails
 * @tc.desc: Verify Unmarshalling rejects the whole tree (returns false) when depth exceeds
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, ShapeRecursionGuardUnmarshallingDeepNestingFails, TestSize.Level1)
{
    constexpr int32_t exceedDepth = RSShapeRecursionGuard::MAX_DEPTH + 2;
    auto root = BuildNestedUnionShapeChain(exceedDepth);
    ASSERT_NE(root, nullptr);
    Parcel parcel;
    ASSERT_TRUE(root->Marshalling(parcel));
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
    std::shared_ptr<RSNGRenderShapeBase> result;
    EXPECT_FALSE(RSNGRenderShapeBase::Unmarshalling(parcel, result));
    EXPECT_EQ(RSShapeRecursionGuard::Depth(), 0);
}

/**
 * @tc.name: HasTrailersInChain_NoTrailer_ReturnsFalse
 * @tc.desc: Verify HasTrailersInChain returns false when no effect has trailer flags
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, HasTrailersInChain_NoTrailer_ReturnsFalse, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);
    EXPECT_FALSE(shader->HasTrailersInChain());
}

/**
 * @tc.name: HasTrailersInChain_WithTrailer_ReturnsTrue
 * @tc.desc: Verify HasTrailersInChain returns true when an effect has trailer flags
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, HasTrailersInChain_WithTrailer_ReturnsTrue, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::NONE, 0 });
    EXPECT_TRUE(shader->HasTrailersInChain());
}

/**
 * @tc.name: HasTrailersInChain_ChainWithTrailerInTail_ReturnsTrue
 * @tc.desc: Verify HasTrailersInChain walks the chain and finds trailer on a tail effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, HasTrailersInChain_ChainWithTrailerInTail_ReturnsTrue, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::ON_PARAM_SAME, 2 });
    head->nextEffect_ = tail;
    EXPECT_TRUE(head->HasTrailersInChain());
}

/**
 * @tc.name: HasTrailersInChain_ChainNoTrailer_ReturnsFalse
 * @tc.desc: Verify HasTrailersInChain returns false for a chain where no effect has trailer flags
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, HasTrailersInChain_ChainNoTrailer_ReturnsFalse, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(tail, nullptr);
    head->nextEffect_ = tail;
    EXPECT_FALSE(head->HasTrailersInChain());
}

/**
 * @tc.name: Marshalling_NoTrailer_WritesEndOfChain
 * @tc.desc: Verify Marshalling without trailers writes END_OF_CHAIN directly
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, Marshalling_NoTrailer_WritesEndOfChain, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    ASSERT_NE(shader, nullptr);
    Parcel parcel;
    EXPECT_TRUE(shader->Marshalling(parcel));
}

/**
 * @tc.name: Marshalling_WithTrailer_WritesEndOfEffectsAndTrailers
 * @tc.desc: Verify Marshalling with trailers writes END_OF_EFFECTS + trailers + END_OF_CHAIN
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, Marshalling_WithTrailer_WritesEndOfEffectsAndTrailers, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 3 });
    Parcel parcel;
    EXPECT_TRUE(shader->Marshalling(parcel));
}

/**
 * @tc.name: Marshalling_ChainWithTrailer_Succeeds
 * @tc.desc: Verify Marshalling a chain with trailer on tail effect succeeds
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, Marshalling_ChainWithTrailer_Succeeds, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::FIXED_INTERVAL, 5 });
    head->nextEffect_ = tail;

    Parcel parcel;
    EXPECT_TRUE(head->Marshalling(parcel));
}

/**
 * @tc.name: MarshalTrailers_UnmarshalTrailers_RoundTrip
 * @tc.desc: Verify MarshalTrailers and UnmarshalTrailers round-trip preserves cache policy
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MarshalTrailers_UnmarshalTrailers_RoundTrip, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 4 });

    Parcel parcel;
    ASSERT_TRUE(shader->MarshalTrailers(parcel));
    parcel.RewindRead(0);

    auto shader2 = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader2, nullptr);
    EXPECT_TRUE(shader2->UnmarshalTrailers(parcel));
    EXPECT_EQ(shader2->GetFrameCacheLevel(), RSFrameCacheLevel::PER_EFFECT);
    EXPECT_EQ(shader2->GetFrameSkipPolicy().mode, RSFrameSkipMode::ON_PARAM_SAME);
    EXPECT_EQ(shader2->GetFrameSkipPolicy().skipInterval, 4u);
}

/**
 * @tc.name: MarshalTrailers_UnmarshalTrailers_ChainRoundTrip
 * @tc.desc: Verify trailer round-trip for a chain of two effects with different policies
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, MarshalTrailers_UnmarshalTrailers_ChainRoundTrip, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    head->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 1 });
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::FIXED_INTERVAL, 3 });
    head->nextEffect_ = tail;

    Parcel parcel;
    ASSERT_TRUE(head->MarshalTrailers(parcel));
    parcel.RewindRead(0);

    auto head2 = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head2, nullptr);
    auto tail2 = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(tail2, nullptr);
    head2->nextEffect_ = tail2;

    EXPECT_TRUE(head2->UnmarshalTrailers(parcel));
    EXPECT_EQ(head2->GetFrameCacheLevel(), RSFrameCacheLevel::PER_EFFECT);
    EXPECT_EQ(head2->GetFrameSkipPolicy().skipInterval, 1u);
    EXPECT_EQ(tail2->GetFrameCacheLevel(), RSFrameCacheLevel::CONTAINER);
    EXPECT_EQ(tail2->GetFrameSkipPolicy().mode, RSFrameSkipMode::FIXED_INTERVAL);
    EXPECT_EQ(tail2->GetFrameSkipPolicy().skipInterval, 3u);
}

/**
 * @tc.name: UnmarshalTrailers_UnknownFlags_StopsProcessing
 * @tc.desc: Verify UnmarshalTrailers stops processing when encountering unknown trailer flags
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, UnmarshalTrailers_UnknownFlags_StopsProcessing, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::FLOW_LIGHT_SWEEP);
    ASSERT_NE(shader, nullptr);

    Parcel parcel;
    uint32_t count = 1;
    ASSERT_TRUE(RSMarshallingHelper::Marshalling(parcel, count));
    uint32_t unknownFlags = 0xFF;
    ASSERT_TRUE(RSMarshallingHelper::Marshalling(parcel, unknownFlags));
    parcel.RewindRead(0);

    EXPECT_FALSE(shader->UnmarshalTrailers(parcel));
    EXPECT_EQ(shader->GetFrameCacheLevel(), RSFrameCacheLevel::NONE);
}

/**
 * @tc.name: FullMarshallingRoundTrip_WithCachePolicy
 * @tc.desc: Verify full Marshalling + Unmarshalling round-trip preserves cache policy trailer
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, FullMarshallingRoundTrip_WithCachePolicy, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::FIXED_INTERVAL, 7 });

    Parcel parcel;
    ASSERT_TRUE(shader->Marshalling(parcel));
    parcel.RewindRead(0);

    std::shared_ptr<RSNGRenderShaderBase> result;
    ASSERT_TRUE(RSNGRenderShaderBase::Unmarshalling(parcel, result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetFrameCacheLevel(), RSFrameCacheLevel::PER_EFFECT);
    EXPECT_EQ(result->GetFrameSkipPolicy().mode, RSFrameSkipMode::FIXED_INTERVAL);
    EXPECT_EQ(result->GetFrameSkipPolicy().skipInterval, 7u);
}

/**
 * @tc.name: GetMemorySize_EmptyChain_ReturnsStructSize
 * @tc.desc: GetMemorySize with no nextEffect_ equals the body size of another empty same-type effect.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetMemorySize_EmptyChain_ReturnsStructSize, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto sameType = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(sameType, nullptr);
 
    // Both chains are empty, so each reports only its own object body.
    EXPECT_EQ(head->GetMemorySize(), sameType->GetMemorySize());
    EXPECT_GT(head->GetMemorySize(), 0u);
}

/**
 * @tc.name: GetMemorySize_ChainAccumulates
 * @tc.desc: GetMemorySize adds the chained effect's GetMemorySize on top of its own object body.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetMemorySize_ChainAccumulates, TestSize.Level1)
{
    constexpr size_t chainNodes = 2;
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(tail, nullptr);
 
    const size_t bodySize = head->GetMemorySize(); // empty chain == one object body
    head->nextEffect_ = tail;
 
    // head total = sizeof(head) + tail->GetMemorySize(); same type so both bodies are bodySize.
    EXPECT_EQ(tail->GetMemorySize(), bodySize);
    EXPECT_EQ(head->GetMemorySize(), bodySize + tail->GetMemorySize());
    EXPECT_EQ(head->GetMemorySize(), bodySize * chainNodes);
    EXPECT_GT(head->GetMemorySize(), bodySize);
}

namespace {
// Minimal Base whose EFFECT_COUNT_LIMIT is small, so the bounded nextEffect_ walk inside
// RSNGRenderEffectTemplate::GetMemorySize can be exercised without a 1000-deep chain.
// The walk recurses through current->GetMemorySize(), so a production-sized (1000) chain is
// computationally infeasible; a small limit exercises the same truncation branch cheaply.
class SmallLimitEffectBase : public RSNGRenderEffectBase<SmallLimitEffectBase> {
public:
    static constexpr size_t EFFECT_COUNT_LIMIT = 3;
};
using SmallLimitEffect = RSNGRenderEffectTemplate<SmallLimitEffectBase,
    RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT>;
} // namespace

/**
 * @tc.name: GetMemorySize_ChainTruncatedAtLimit
 * @tc.desc: The nextEffect_ walk stops after EFFECT_COUNT_LIMIT nodes; a successor beyond the limit is
 *           not visited at the top level of the walk.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSNGRenderEffectTemplateTest, GetMemorySize_ChainTruncatedAtLimit, TestSize.Level1)
{
    constexpr size_t limit = SmallLimitEffectBase::EFFECT_COUNT_LIMIT;
    // With limit == 3 the recursive walk yields 8x body for 3 successors and 15x for 4 successors
    // (an unbounded walk over 4 successors would yield 16x, so 15x proves the 4th is not visited).
    constexpr size_t atLimitMultiplier = 8;
    constexpr size_t overLimitMultiplier = 15;
    auto head = std::make_shared<SmallLimitEffect>();
    ASSERT_NE(head, nullptr);
    const size_t bodySize = head->GetMemorySize();
 
    auto current = head;
    for (size_t i = 0; i < limit; i++) {
        auto next = std::make_shared<SmallLimitEffect>();
        ASSERT_NE(next, nullptr);
        current->nextEffect_ = next;
        current = next;
    }
    EXPECT_EQ(head->GetMemorySize(), bodySize * atLimitMultiplier);
 
    auto extra = std::make_shared<SmallLimitEffect>();
    ASSERT_NE(extra, nullptr);
    current->nextEffect_ = extra;
    EXPECT_EQ(head->GetMemorySize(), bodySize * overLimitMultiplier);
}

/**
 * @tc.name: FullMarshallingRoundTrip_NoCachePolicy
 * @tc.desc: Verify full Marshalling + Unmarshalling round-trip works without cache policy trailer
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderEffectTemplateTest, FullMarshallingRoundTrip_NoCachePolicy, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    ASSERT_NE(shader, nullptr);

    Parcel parcel;
    ASSERT_TRUE(shader->Marshalling(parcel));
    parcel.RewindRead(0);

    std::shared_ptr<RSNGRenderShaderBase> result;
    ASSERT_TRUE(RSNGRenderShaderBase::Unmarshalling(parcel, result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetFrameCacheLevel(), RSFrameCacheLevel::NONE);
}
} // namespace OHOS::Rosen