/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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
#include "ui_effect/mask/include/binocular_mask_para.h"
#include "ui_effect/mask/include/fractal_glass_mask_para.h"
#include "ui_effect/mask/include/pixel_map_mask_para.h"
#include "ui_effect/mask/include/radial_gradient_mask_para.h"
#include "ui_effect/mask/include/ripple_mask_para.h"
#include "ui_effect/mask/include/sweep_refraction_mask_para.h"
#include "ui_effect/mask/include/wave_gradient_mask_para.h"
#include "ui_effect/mask/include/wave_disturbance_mask_para.h"
#include "ui_effect/property/include/rs_ui_mask_base.h"
#include "ui_effect/mask/include/image_mask_para.h"
#include "ui_effect/mask/include/use_effect_mask_para.h"

#include "platform/common/rs_log.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSUIMaskBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSUIMaskBaseTest::SetUpTestCase() {}
void RSUIMaskBaseTest::TearDownTestCase() {}
void RSUIMaskBaseTest::SetUp() {}
void RSUIMaskBaseTest::TearDown() {}

/**
 * @tc.name: RSNGMaskBaseCreate001
 * @tc.desc: Calling Create(RSNGEffectType::RIPPLE_MASK) should return a non-null RSNGRippleMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate001, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    auto ripple = std::static_pointer_cast<RSNGRippleMask>(mask);
    EXPECT_NE(ripple, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate002
 * @tc.desc: Calling Create(RSNGEffectType::PIXEL_MAP_MASK) should return a non-null RSNGPixelMapMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate002, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::PIXEL_MAP_MASK);
    EXPECT_NE(mask, nullptr);
    auto pixelMap = std::static_pointer_cast<RSNGPixelMapMask>(mask);
    EXPECT_NE(pixelMap, nullptr);
}


/**
 * @tc.name: RSNGMaskBaseCreate003
 * @tc.desc: Calling Create(nullptr) should immediately return nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate003, TestSize.Level1)
{
    std::shared_ptr<MaskPara> nullPara = nullptr;
    auto mask = RSNGMaskBase::Create(nullPara);
    EXPECT_EQ(mask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate004
 * @tc.desc: After passing RippleMaskPara, RSNGRippleMask with the set parameters should be returned.
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate004, TestSize.Level1)
{
    auto para = std::make_shared<RippleMaskPara>();
    para->SetRadius(5.5f);
    para->SetWidth(3.3f);
    Vector2f center(1.1f, 2.2f);
    para->SetCenter(center);
    para->SetWidthCenterOffset(0.5f);

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto ripple = std::static_pointer_cast<RSNGRippleMask>(mask);
    EXPECT_NE(ripple, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate005
 * @tc.desc: After receiving PixelMapMaskPara, RSNGPixelMapMask with the set parameters should be returned.
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate005, TestSize.Level1)
{
    auto para = std::make_shared<PixelMapMaskPara>();
    Vector4f src(0.1f, 0.2f, 0.3f, 0.4f);
    para->SetSrc(src);
    Vector4f dst(0.3f, 0.5f, 0.6f, 0.7f);
    para->SetDst(dst);
    para->SetFillColor({ 0.2f, 0.4f, 0.6f, 0.8f });

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto pixelMap = std::static_pointer_cast<RSNGPixelMapMask>(mask);
    EXPECT_NE(pixelMap, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate006
 * @tc.desc: If the MaskPara is not of type RIPPLE/PIXEL_MAP, it should return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate006, TestSize.Level1)
{
    auto para = std::make_shared<RadialGradientMaskPara>();
    Vector2f center(1.0f, 1.0f);
    para->SetCenter(center);
    para->SetRadiusX(7.7f);
    para->SetRadiusY(8.8f);

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate007
 * @tc.desc: Calling Create(RSNGEffectType::WAVE_GRADIENT_MASK) should return a non-null RSNGWaveGradientMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate007, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::WAVE_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    auto waveGradient = std::static_pointer_cast<RSNGWaveGradientMask>(mask);
    EXPECT_NE(waveGradient, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate008
 * @tc.desc: After passing WaveGradientMaskPara, RSNGWaveGradientMask with the set parameters should be returned.
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate008, TestSize.Level1)
{
    auto para = std::make_shared<WaveGradientMaskPara>();
    Vector2f waveCenter(1.5f, 2.5f);
    para->SetWaveCenter(waveCenter);
    para->SetBlurRadius(3.0f);
    para->SetWaveWidth(2.5f);
    para->SetPropagationRadius(8.0f);
    para->SetTurbulenceStrength(0.7f);
 
    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto waveGradient = std::static_pointer_cast<RSNGWaveGradientMask>(mask);
    EXPECT_NE(waveGradient, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate009
 * @tc.desc: test creat useEffectmask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate009, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::USE_EFFECT_MASK);
    EXPECT_NE(mask, nullptr);
    auto ripple = std::static_pointer_cast<RSNGUseEffectMask>(mask);
    EXPECT_NE(ripple, nullptr);
}
 
/**
 * @tc.name: RSNGMaskBaseCreate010
 * @tc.desc: test creat imageMask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate010, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::IMAGE_MASK);
    EXPECT_NE(mask, nullptr);
    auto ripple = std::static_pointer_cast<RSNGImageMask>(mask);
    EXPECT_NE(ripple, nullptr);
}
 
/**
 * @tc.name: RSNGMaskBaseCreate011
 * @tc.desc: test creat useEffectmask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate011, TestSize.Level1)
{
    auto para = std::make_shared<UseEffectMaskPara>();
    std::shared_ptr<Media::PixelMap> pixelMap;
    para->SetPixelMap(pixelMap);
    para->SetUseEffect(true);
    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
}
 
/**
 * @tc.name: RSNGMaskBaseCreate012
 * @tc.desc: test creat useEffectmask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate012, TestSize.Level1)
{
    auto para = std::make_shared<ImageMaskPara>();
    std::shared_ptr<Media::PixelMap> pixelMap;
    para->SetPixelMap(pixelMap);
    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate013
 * @tc.desc: Calling Create(RSNGEffectType::NOISY_FRAME_GRADIENT_MASK) should return a mask with type
 * NOISY_FRAME_GRADIENT_MASK
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate013, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::NOISY_FRAME_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_EQ(mask->GetType(), RSNGEffectType::NOISY_FRAME_GRADIENT_MASK);
}

/**
 * @tc.name: RSNGMaskBaseCreate014
 * @tc.desc: Calling Create(RSNGEffectType::WAVE_DISTURBANCE_MASK)
 *           should return a non-null RSNGWaveDisturbanceMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate014, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::WAVE_DISTURBANCE_MASK);
    EXPECT_NE(mask, nullptr);
    auto waveDisturbance = std::static_pointer_cast<RSNGWaveDisturbanceMask>(mask);
    EXPECT_NE(waveDisturbance, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate015
 * @tc.desc: Calling Create(RSNGEffectType::FRACTAL_GLASS_MASK) should return a non-null RSNGFractalGlassMask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate015, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::FRACTAL_GLASS_MASK);
    EXPECT_NE(mask, nullptr);
    auto fractalGlassMask = std::static_pointer_cast<RSNGFractalGlassMask>(mask);
    EXPECT_NE(fractalGlassMask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate016
 * @tc.desc: After passing FractalGlassMaskPara, RSNGFractalGlassMask with parameters should be returned
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate016, TestSize.Level1)
{
    auto para = std::make_shared<FractalGlassMaskPara>();
    Vector4f src(0.0f, 0.0f, 1.0f, 1.0f);
    para->SetSrc(src);
    Vector4f dst(0.0f, 0.0f, 0.5f, 0.5f);
    para->SetDst(dst);
    para->SetGlassNum(25.0f);
    para->SetGlassStrength(1.0f);
    para->SetGlassSoftness(0.001f);
    para->SetIsSymmetric(true);

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto fractalGlassMask = std::static_pointer_cast<RSNGFractalGlassMask>(mask);
    EXPECT_NE(fractalGlassMask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate017
 * @tc.desc: Calling Create(RSNGEffectType::BINOCULAR_MASK) should return a non-null RSNGBinocularMask
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate017, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::BINOCULAR_MASK);
    EXPECT_NE(mask, nullptr);
    auto binocularMask = std::static_pointer_cast<RSNGBinocularMask>(mask);
    EXPECT_NE(binocularMask, nullptr);
}

/**
 * @tc.name: RSNGMaskBaseCreate018
 * @tc.desc: After passing BinocularMaskPara, RSNGBinocularMask with parameters should be returned
 * @tc.type: FUNC
 */
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate018, TestSize.Level1)
{
    auto para = std::make_shared<BinocularMaskPara>();
    para->SetRadiusX(0.5f);
    para->SetRadiusY(0.8f);
    para->SetGap(0.3f);
    para->SetSoftness(0.4f);

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto binocularMask = std::static_pointer_cast<RSNGBinocularMask>(mask);
    EXPECT_NE(binocularMask, nullptr);
}

/**
* @tc.name: RSNGMaskBaseCreate019
* @tc.desc: Calling Create(RSNGEffectType::SWEEP_REFRACTION_MASK) should return a non-null RSNGSweepRefractionMask
* @tc.type: FUNC
*/
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate019, TestSize.Level1)
{
    auto mask = RSNGMaskBase::Create(RSNGEffectType::SWEEP_REFRACTION_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_EQ(mask->GetType(), RSNGEffectType::SWEEP_REFRACTION_MASK);
    auto sweepRefraction = std::static_pointer_cast<RSNGSweepRefractionMask>(mask);
    EXPECT_NE(sweepRefraction, nullptr);
}

/**
* @tc.name: RSNGMaskBaseCreate020
* @tc.desc: After passing SweepRefractionMaskPara, RSNGSweepRefractionMask with the set parameters should be returned.
* @tc.type: FUNC
*/
HWTEST_F(RSUIMaskBaseTest, RSNGMaskBaseCreate020, TestSize.Level1)
{
    auto para = std::make_shared<SweepRefractionMaskPara>();
    para->SetMaskRadius(1.5f);
    para->SetEdgeThickness(500.0f);
    para->SetRefractAmount(0.3f);
    para->SetRippleWidth(0.4f);
    para->SetSweepOffset(0.25f);
    para->SetChromaDelta(0.08f);
    para->SetShapeType(1);
    para->SetCornerRadius(16.0f);
    para->SetPrismWidth(360.0f);
    para->SetPrismHeight(140.0f);
    Vector2f center(0.5f, 0.5f);
    para->SetSweepCenter(center);

    auto mask = RSNGMaskBase::Create(para);
    EXPECT_NE(mask, nullptr);
    auto sweepRefraction = std::static_pointer_cast<RSNGSweepRefractionMask>(mask);
    EXPECT_NE(sweepRefraction, nullptr);
    EXPECT_EQ(mask->GetType(), RSNGEffectType::SWEEP_REFRACTION_MASK);
}
} // namespace OHOS::Rosen