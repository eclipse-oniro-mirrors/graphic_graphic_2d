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

#include "ng_filter_test_utils.h"
#include "rs_graphic_test.h"
#include "rs_graphic_test_img.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
const int SCREEN_WIDTH = 1200;
const int SCREEN_HEIGHT = 1800;
const int NODE_COLUMN_COUNT = 3;
const int NODE_ROW_COUNT = 3;
const int NODE_WIDTH = SCREEN_WIDTH / NODE_COLUMN_COUNT;
const int NODE_HEIGHT = SCREEN_HEIGHT / NODE_ROW_COUNT;
const int NODE_COUNT = NODE_COLUMN_COUNT * NODE_ROW_COUNT;

const std::string BACKGROUND_PATH = "/data/local/tmp/bg1.png";
const std::string DEPTH_PATH = "/data/local/tmp/depth1.png";
const float PARTICLES_OFF_SIZE = 0.0f;
const float NO_DISTORTION = 0.0f;

// The last cell of every grid feeds an abnormal value of the swept parameter.
const float ABNORMAL_TARGET_DEPTH = -0.50f;
const float ABNORMAL_WAVE_WIDTH = -0.30f;
const float ABNORMAL_PARTICLE_SIZE = -0.10f;
const float ABNORMAL_GRID_SCALE = 0.0f;
const float ABNORMAL_DISTORT_FACTOR = -1.50f;
const float ABNORMAL_DISTORT_LEAD = 1.50f;
const float ABNORMAL_PARTICLE_PROGRESS = 1.5f;

const std::vector<float> lightTargetDepthValues = { 0.00f, 0.10f, 0.20f, 0.30f, 0.40f, 0.50f, 0.60f, 0.70f,
    ABNORMAL_TARGET_DEPTH };
const float LIGHT_POSITION_WAVE_WIDTH = 0.30f;
const std::vector<float> lightWaveWidthValues = { 0.05f, 0.10f, 0.16f, 0.22f, 0.30f, 0.40f, 0.52f, 0.66f,
    ABNORMAL_WAVE_WIDTH };
const float LIGHT_WIDTH_TARGET_DEPTH = 0.12f;
const float LIGHT_SWEEP_WHITE = 0.55f;
const float LIGHT_SWEEP_BRIGHTNESS = 1.0f;
const float LIGHT_BLEND_OPACITY = 0.85f;
const float LIGHT_GATE_THRESHOLD = 0.12f;
const float LIGHT_GATE_SOFTNESS = 0.45f;

const std::vector<float> particleSizeValues = { 0.03f, 0.05f, 0.08f, 0.11f, 0.15f, 0.20f, 0.21f, 0.24f,
    ABNORMAL_PARTICLE_SIZE };
const float PARTICLE_FIXED_GRID_SCALE = 17.3321f;
const std::vector<float> particleGridScaleValues = { 3.0f, 5.0f, 7.0f, 10.0f, 14.0f, 20.0f, 28.0f, 40.0f,
    ABNORMAL_GRID_SCALE };
const float PARTICLE_FIXED_SIZE = 0.15f;
const float PARTICLE_WAVE_WIDTH = 0.45f;
const float PARTICLE_TARGET_DEPTH = 0.30f;
const float PARTICLE_BRIGHTNESS = 1.0f;
const float PARTICLE_SWEEP_WHITE = 0.0f;
const float PARTICLE_SWEEP_BRIGHTNESS = 1.0f;
const float PARTICLE_BLEND_OPACITY = 1.0f;
const float PARTICLE_GATE_THRESHOLD = 0.10f;
const float PARTICLE_GATE_SOFTNESS = 0.60f;
const std::vector<float> particleProgressValues = { 0.0f, 0.125f, 0.25f, 0.375f, 0.5f, 0.625f, 0.75f, 0.875f,
    ABNORMAL_PARTICLE_PROGRESS };

const std::vector<float> distortFactorValues = { -0.10f, -0.18f, -0.26f, -0.34f, -0.42f, -0.52f, -0.62f, -0.72f,
    ABNORMAL_DISTORT_FACTOR };
const float DISTORT_FIXED_LEAD = 0.03751f;
const std::vector<float> distortLeadValues = { -0.30f, -0.20f, -0.12f, -0.06f, 0.0f, 0.06f, 0.12f, 0.20f,
    ABNORMAL_DISTORT_LEAD };
const float DISTORT_FIXED_FACTOR = -0.42f;
const float DISTORT_TARGET_DEPTH = 0.30f;
const float DISTORT_WAVE_WIDTH = 0.45f;
const float DISTORT_BLEND_OPACITY = 0.0f;

void InitSweepLightParticleFilter(
    const std::shared_ptr<RSNGSweepLightParticleFilter>& filter, const std::shared_ptr<Media::PixelMap>& depthImage)
{
    filter->Setter<SweepLightParticleDepthImageTag>(depthImage);
    filter->Setter<SweepLightParticleSweepTargetDepthTag>(0.597f);
    filter->Setter<SweepLightParticleSweepWaveWidthTag>(0.4338f);
    filter->Setter<SweepLightParticleSweepDepthIntensityTag>(0.781f);
    filter->Setter<SweepLightParticleSweepDepthMultiplierTag>(Vector2f(1.4f, -1.4f));
    filter->Setter<SweepLightParticleDistortLeadTag>(0.03751f);
    filter->Setter<SweepLightParticleDistortMultiplierTag>(Vector2f(0.81658f, -0.97841f));
    filter->Setter<SweepLightParticleDistortFactorTag>(-0.30f);
    filter->Setter<SweepLightParticleParticleGridScaleTag>(17.3321f);
    filter->Setter<SweepLightParticleParticleSizeTag>(0.14905f);
    filter->Setter<SweepLightParticleParticleSizeRandomnessTag>(0.27345f);
    filter->Setter<SweepLightParticleParticlePositionJitterTag>(1.0f);
    filter->Setter<SweepLightParticleParticleMoveSpeedTag>(0.45068f);
    filter->Setter<SweepLightParticleParticleLayerScaleTag>(Vector2f(6.35878f, 2.14402f));
    filter->Setter<SweepLightParticleParticleBloomSizeTag>(0.20464f);
    filter->Setter<SweepLightParticleParticleBloomStrengthTag>(2.80542f);
    filter->Setter<SweepLightParticleParticleBrightnessTag>(0.69136f);
    filter->Setter<SweepLightParticleParticleOpacityTag>(1.0f);
    filter->Setter<SweepLightParticleParticleDepthAccelerationTag>(1.83406f);
    filter->Setter<SweepLightParticleParticleDensityTag>(Vector2f(0.47351f, 0.10761f));
    filter->Setter<SweepLightParticleParticleRadiusTag>(Vector2f(2.0f, 1.0f));
    filter->Setter<SweepLightParticleParticleFlickerStrengthTag>(0.67095f);
    filter->Setter<SweepLightParticleParticleFlickerFreqTag>(15.9124f);
    filter->Setter<SweepLightParticleParticleColorFromBgTag>(1.0f);
    filter->Setter<SweepLightParticleParticleSaturationTag>(1.87805f);
    filter->Setter<SweepLightParticleParticleProgressTag>(0.432f);
    filter->Setter<SweepLightParticleParticleColorTag>(Vector4f(1.0f, 1.0f, 0.5608f, 1.0f));
    filter->Setter<SweepLightParticleBlendOpacityTag>(0.77011f);
    filter->Setter<SweepLightParticleBlendMaskStrengthTag>(0.0f);
    filter->Setter<SweepLightParticleParticleStrengthTag>(1.0f);
    filter->Setter<SweepLightParticleParticleGateTag>(Vector2f(0.3379f, 0.6984f));
    filter->Setter<SweepLightParticleSweepWhiteTag>(0.5087f);
    filter->Setter<SweepLightParticleSweepBrightnessTag>(0.5f);
}
} // namespace

class NGFilterSweepLightParticleTest : public RSGraphicTest {
public:
    void BeforeEach() override
    {
        SetScreenSize(SCREEN_WIDTH, SCREEN_HEIGHT);
    }

    std::shared_ptr<RSNGSweepLightParticleFilter> CreateNodeFilter(const std::shared_ptr<Media::PixelMap>& depthImage)
    {
        auto filter =
            std::static_pointer_cast<RSNGSweepLightParticleFilter>(CreateFilter(RSNGEffectType::SWEEP_LIGHT_PARTICLE));
        if (filter == nullptr) {
            return nullptr;
        }
        InitSweepLightParticleFilter(filter, depthImage);
        return filter;
    }

    void AddFilterNode(const std::shared_ptr<RSNGFilterBase>& filter, int index)
    {
        const int x = (index % NODE_COLUMN_COUNT) * NODE_WIDTH;
        const int y = (index / NODE_COLUMN_COUNT) * NODE_HEIGHT;
        auto backgroundNode = SetUpNodeBgImage(BACKGROUND_PATH, { x, y, NODE_WIDTH, NODE_HEIGHT });
        if (filter != nullptr) {
            backgroundNode->SetBackgroundNGFilter(filter);
        }
        GetRootNode()->AddChild(backgroundNode);
        RegisterNode(backgroundNode);
    }

    static void ApplyLightBand(
        const std::shared_ptr<RSNGSweepLightParticleFilter>& filter, float targetDepth, float waveWidth)
    {
        filter->Setter<SweepLightParticleDistortFactorTag>(NO_DISTORTION);
        filter->Setter<SweepLightParticleSweepTargetDepthTag>(targetDepth);
        filter->Setter<SweepLightParticleSweepWaveWidthTag>(waveWidth);
        filter->Setter<SweepLightParticleParticleSizeTag>(PARTICLES_OFF_SIZE);
        filter->Setter<SweepLightParticleSweepWhiteTag>(LIGHT_SWEEP_WHITE);
        filter->Setter<SweepLightParticleSweepBrightnessTag>(LIGHT_SWEEP_BRIGHTNESS);
        filter->Setter<SweepLightParticleBlendOpacityTag>(LIGHT_BLEND_OPACITY);
        filter->Setter<SweepLightParticleParticleGateTag>(Vector2f(LIGHT_GATE_THRESHOLD, LIGHT_GATE_SOFTNESS));
    }

    static void ApplyParticleLayer(
        const std::shared_ptr<RSNGSweepLightParticleFilter>& filter, float gridScale, float particleSize)
    {
        filter->Setter<SweepLightParticleDistortFactorTag>(NO_DISTORTION);
        filter->Setter<SweepLightParticleParticleGridScaleTag>(gridScale);
        filter->Setter<SweepLightParticleParticleSizeTag>(particleSize);
        filter->Setter<SweepLightParticleSweepTargetDepthTag>(PARTICLE_TARGET_DEPTH);
        filter->Setter<SweepLightParticleSweepWaveWidthTag>(PARTICLE_WAVE_WIDTH);
        filter->Setter<SweepLightParticleParticleBrightnessTag>(PARTICLE_BRIGHTNESS);
        filter->Setter<SweepLightParticleSweepWhiteTag>(PARTICLE_SWEEP_WHITE);
        filter->Setter<SweepLightParticleSweepBrightnessTag>(PARTICLE_SWEEP_BRIGHTNESS);
        filter->Setter<SweepLightParticleBlendOpacityTag>(PARTICLE_BLEND_OPACITY);
        filter->Setter<SweepLightParticleParticleGateTag>(Vector2f(PARTICLE_GATE_THRESHOLD, PARTICLE_GATE_SOFTNESS));
    }

    static void ApplyDistortion(
        const std::shared_ptr<RSNGSweepLightParticleFilter>& filter, float distortFactor, float distortLead)
    {
        filter->Setter<SweepLightParticleDistortFactorTag>(distortFactor);
        filter->Setter<SweepLightParticleDistortLeadTag>(distortLead);
        filter->Setter<SweepLightParticleSweepTargetDepthTag>(DISTORT_TARGET_DEPTH);
        filter->Setter<SweepLightParticleSweepWaveWidthTag>(DISTORT_WAVE_WIDTH);
        filter->Setter<SweepLightParticleParticleSizeTag>(PARTICLES_OFF_SIZE);
        filter->Setter<SweepLightParticleBlendOpacityTag>(DISTORT_BLEND_OPACITY);
    }
};

// Final effect 1a: the light band slides through the depth range.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Light_Position_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyLightBand(filter, lightTargetDepthValues[i], LIGHT_POSITION_WAVE_WIDTH);
        AddFilterNode(filter, i);
    }
}

// Final effect 1b: the light band grows thicker at a fixed depth.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Light_Width_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyLightBand(filter, LIGHT_WIDTH_TARGET_DEPTH, lightWaveWidthValues[i]);
        AddFilterNode(filter, i);
    }
}

// Final effect 2a: the dots grow at a fixed grid.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Particle_Size_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyParticleLayer(filter, PARTICLE_FIXED_GRID_SCALE, particleSizeValues[i]);
        AddFilterNode(filter, i);
    }
}

// Final effect 2b: the grid gets finer at a fixed dot size.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Particle_Density_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyParticleLayer(filter, particleGridScaleValues[i], PARTICLE_FIXED_SIZE);
        AddFilterNode(filter, i);
    }
}

// Final effect 3a: the warp strength grows inside a band of fixed depth and thickness.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Distort_Strength_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyDistortion(filter, distortFactorValues[i], DISTORT_FIXED_LEAD);
        AddFilterNode(filter, i);
    }
}

// Final effect 3b: the warped band walks through the depth range at a fixed strength.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Distort_Lead_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        ApplyDistortion(filter, DISTORT_FIXED_FACTOR, distortLeadValues[i]);
        AddFilterNode(filter, i);
    }
}

// Final effect 4: the particle timeline sweeps its full 0-1 progress range.
GRAPHIC_TEST(NGFilterSweepLightParticleTest, EFFECT_TEST, Set_NG_Filter_Sweep_Light_Particle_Particle_Progress_Test)
{
    auto depthImage = DecodePixelMap(DEPTH_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
    ASSERT_NE(depthImage, nullptr);
    for (int i = 0; i < NODE_COUNT; i++) {
        auto filter = CreateNodeFilter(depthImage);
        ASSERT_NE(filter, nullptr);
        filter->Setter<SweepLightParticleParticleProgressTag>(particleProgressValues[i]);
        AddFilterNode(filter, i);
    }
}

} // namespace OHOS::Rosen
