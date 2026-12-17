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

#include <iostream>

#include "draw/canvas.h"
#include "effect/rs_render_shape_base.h"
#include "image_source.h"
#include "pixel_map.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_canvas_node.h"
#include "ui/rs_effect_node.h"
#include "ui/rs_root_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_context_manager.h"
#include "ui/rs_ui_director.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"
#include "ui_effect/property/include/rs_ui_mask_base.h"
#include "ui_effect/property/include/rs_ui_shader_base.h"
#include "ui_effect/property/include/rs_ui_shape_base.h"
#include "wm/window.h"

using namespace OHOS;
using namespace OHOS::Rosen;
constexpr uint64_t screenId = 0;
namespace {
const std::string DEFAULT_IMAGE_PATH = "/data/local/tmp/backgroundImage.jpg";

constexpr int WINDOW_OFFSET = 200;
constexpr int WINDOW_WIDTH = 645;
constexpr int WINDOW_HEIGHT = 1333;
constexpr int CANVAS_OFFSET_X = 150;
constexpr int CANVAS_OFFSET_Y = 500;
constexpr int CANVAS_WIDTH = 450;
constexpr int CANVAS_HEIGHT = 600;
constexpr int ANIM_DURATION = 600;
constexpr int WAIT_TIME = 5;

const std::vector<RRect> RRECT_PARAMS = {
    RRect{RectT<float>{0, 0, CANVAS_WIDTH, CANVAS_HEIGHT}, 30.0f, 30.0f},
    RRect{RectT<float>{0, 0, 250, 400}, 30.0f, 30.0f},
    RRect{RectT<float>{100, 300, 445, 250}, 30.0f, 30.0f},
};

const std::vector<Vector2f> LU_CORNER_SEQ = {
    { 0.0f, 0.01f }, { 0.008f, 0.016f }, { 0.025f, 0.019f }, { 0.05f, 0.02f }, { 0.05f, 0.02f }, { 0.05f, 0.02f },
    { 0.05f, 0.02f }, { 0.09f, 0.014f }, { 0.11f, 0.01f }, { 0.11f, 0.008f }, { 0.09f, 0.007f }, { 0.05f, 0.008f },
    { -0.01f, 0.01f }, { -0.0075f, 0.008f }, { -0.005f, 0.0075f }, { -0.0025f, 0.008f }, { -0.101f, 0.01f }
};
const std::vector<Vector2f> RU_CORNER_SEQ = {
    { 1.0f, 0.01f }, { 0.992f, 0.016f }, { 0.975f, 0.019f }, { 0.95f, 0.02f }, { 0.95f, 0.02f }, { 0.95f, 0.02f },
    { 0.95f, 0.02f }, { 0.91f, 0.014f }, { 0.89f, 0.01f }, { 0.89f, 0.008f }, { 0.91f, 0.007f }, { 0.95f, 0.008f },
    { 1.01f, 0.01f }, { 1.008f, 0.008f }, { 1.005f, 0.0075f }, { 1.0025f, 0.008f }, { 1.1f, 0.01f }
};
const std::vector<Vector2f> RB_CORNER_SEQ = {
    { 1.1f, 0.34f }, { 1.077f, 0.338f }, { 1.06f, 0.335f }, { 1.05f, 0.33f }, { 1.05f, 0.33f }, { 1.05f, 0.33f },
    { 1.05f, 0.33f }, { 1.068f, 0.452f }, { 1.081f, 0.576f }, { 1.09f, 0.702f }, { 1.094f, 0.831f }, { 1.094f, 0.962f },
    { 1.09f, 1.095f }, { 1.0925f, 1.094f }, { 1.095f, 1.0925f }, { 1.0975f, 1.09125f }, { 1.1f, 1.09125f }
};
const std::vector<Vector2f> LB_CORNER_SEQ = {
    { -0.1f, 0.34f }, { -0.077f, 0.338f }, { -0.06f, 0.335f }, { -0.05f, 0.33f }, { -0.05f, 0.33f }, { -0.05f, 0.33f },
    { -0.05f, 0.33f }, { -0.068f, 0.452f }, { -0.081f, 0.576f }, { -0.09f, 0.702f }, { -0.094f, 0.831f },
    { -0.094f, 0.962f }, { -0.09f, 1.095f }, { -0.096f, 1.094f }, { -0.1f, 1.0925f }, { -0.101f, 1.09125f },
    { -0.1f, 1.09125f }
};
const std::vector<Vector2f> BARREL_DISTORTION_SEQ = {
    { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f },
    { 0.0f, 0.0f }, { 0.148f, 0.025f }, { 0.405f, 0.068f }, { 0.551f, 0.092f }, { 0.405f, 0.068f }, { 0.148f, 0.025f },
    { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }, { 0.0f, 0.0f }
};

std::shared_ptr<Media::PixelMap> DecodePixelMap(
    const std::string& pathName, const Media::AllocatorType& allocatorType)
{
    uint32_t errCode = 0;
    std::unique_ptr<Media::ImageSource> imageSource =
        Media::ImageSource::CreateImageSource(pathName, Media::SourceOptions(), errCode);
    if (imageSource == nullptr || errCode != 0) {
        std::cout << "DecodePixelMap: create image source failed, imageSource: " << imageSource <<
         ", errCode: " << errCode << std::endl;
        return nullptr;
    }

    Media::DecodeOptions decodeOpt;
    decodeOpt.allocatorType = allocatorType;
    std::shared_ptr<Media::PixelMap> pixelmap = imageSource->CreatePixelMap(decodeOpt, errCode);
    if (pixelmap == nullptr || errCode != 0) {
        std::cout << "DecodePixelMap: create pixel map failed, pixelmap: " << pixelmap <<
         ", errCode: " << errCode << std::endl;
        return nullptr;
    }
    return pixelmap;
}

using ShapeCreator = std::function<std::shared_ptr<RSNGShapeBase>()>;

static std::unordered_map<RSNGEffectType, ShapeCreator> creatorShape = {
    {RSNGEffectType::SDF_DISTORT_OP_SHAPE,
     [] {
         return std::make_shared<RSNGSDFDistortOpShape>();
    }},
    {RSNGEffectType::SDF_RRECT_SHAPE,
     [] {
         return std::make_shared<RSNGSDFRRectShape>();
    }},
    {RSNGEffectType::SDF_SMOOTH_UNION_OP_SHAPE,
     [] {
         return std::make_shared<RSNGSDFSmoothUnionOpShape>();
    }},
};

namespace FrostedGlassFilterParameters {
    // Default values
    const Vector2f blurParams = Vector2f(48.0f, 4.0f);
    const Vector2f weightsEmboss = Vector2f(1.0f, 1.0f); // (envLight, sd)
    const Vector2f weightsEdl = Vector2f(1.0f, 1.0f); // (envLight, sd)
    const Vector3f refractParams = Vector3f(0.010834f, 0.007349f, 1.2f);
    const Vector2f bgRates = Vector2f(-0.00003f, 1.2f);
    const Vector3f bgKBS = Vector3f(0.010834f, 0.007349f, 1.2f);
    const Vector3f bgPos = Vector3f(0.3f, 0.5f, 1.0f);
    const Vector3f bgNeg = Vector3f(0.5f, 0.5f, 1.0f);
    const Vector3f sdParams = Vector3f(0.0f, 2.0f, 0.0f);
    const Vector2f sdRates = Vector2f(0.0f, 0.0f);
    const Vector3f sdKBS = Vector3f(-0.02f, 2.0f, 4.62f);
    const Vector3f sdPos = Vector3f(1.0f, 1.5f, 2.0f);
    const Vector3f sdNeg = Vector3f(1.7f, 3.0f, 1.0f);
    const Vector3f envLightParams = Vector3f(0.8f, 0.2745f, 2.0f);
    const Vector2f envLightRates = Vector2f(0.0f, 0.0f);
    const Vector3f envLightKBS = Vector3f(0.8f, 0.2745f, 2.0f);
    const Vector3f envLightPos = Vector3f(1.0f, 1.5f, 2.0f);
    const Vector3f envLightNeg = Vector3f(1.7f, 3.0f, 1.0f);
    const Vector2f edLightParams = Vector2f(2.0f, -1.0f);
    const Vector2f edLightAngles = Vector2f(30.0f, 30.0f);
    const Vector2f edLightDir = Vector2f(-1.0f, 1.0f);
    const Vector2f edLightRates = Vector2f(0.0f, 0.0f);
    const Vector3f edLightKBS = Vector3f(0.6027f, 0.64f, 2.0f);
    const Vector3f edLightPos = Vector3f(1.0f, 1.5f, 2.0f);
    const Vector3f edLightNeg = Vector3f(1.7f, 3.0f, 1.0f);
};

namespace FrostedGlassEffectParameters {
    // Default values
    Vector2f blurParams = Vector2f(48.0f, 4.0f);
    Vector2f weightsEmboss = Vector2f(1.0f, 1.0f); // (envLight, sd)
    Vector2f weightsEdl = Vector2f(1.0f, 1.0f); // (envLight, sd)
    Vector3f refractParams = Vector3f(0.010834f, 0.007349f, 1.2f);
    Vector2f bgRates = Vector2f(-0.00003f, 1.2f);
    Vector3f bgKBS = Vector3f(0.010834f, 0.007349f, 1.2f);
    Vector3f bgPos = Vector3f(0.3f, 0.5f, 1.0f);
    Vector3f bgNeg = Vector3f(0.5f, 0.5f, 1.0f);
    float bgAlpha = 1.0f;
    Vector3f sdParams = Vector3f(0.0f, 2.0f, 0.0f);
    Vector2f sdRates = Vector2f(0.0f, 0.0f);
    Vector3f sdKBS = Vector3f(-0.02f, 2.0f, 4.62f);
    Vector3f sdPos = Vector3f(1.0f, 1.5f, 2.0f);
    Vector3f sdNeg = Vector3f(1.7f, 3.0f, 1.0f);
    Vector2f envLightParams = Vector2f(2.f, 2.f);
    Vector2f envLightRates = Vector2f(0.0f, 0.0f);
    Vector3f envLightKBS = Vector3f(0.8f, 0.2745f, 2.0f);
    Vector3f envLightPos = Vector3f(1.0f, 1.5f, 2.0f);
    Vector3f envLightNeg = Vector3f(1.7f, 3.0f, 1.0f);
    Vector2f edLightParams = Vector2f(2.0f, -1.0f);
    Vector2f edLightAngles = Vector2f(30.0f, 30.0f);
    Vector2f edLightDir = Vector2f(-1.0f, 1.0f);
    Vector2f edLightRates = Vector2f(0.0f, 0.0f);
    Vector3f edLightKBS = Vector3f(0.6027f, 0.64f, 2.0f);
    Vector3f edLightPos = Vector3f(1.0f, 1.5f, 2.0f);
    Vector3f edLightNeg = Vector3f(1.7f, 3.0f, 1.0f);
};

std::shared_ptr<RSNGFrostedGlassFilter> CreateDefaultFrostedGlassFilter()
{
    auto frostedGlassFilter = std::make_shared<RSNGFrostedGlassFilter>();
    frostedGlassFilter->Setter<FrostedGlassBlurParamsTag>(FrostedGlassFilterParameters::blurParams);
    frostedGlassFilter->Setter<FrostedGlassWeightsEmbossTag>(FrostedGlassFilterParameters::weightsEmboss);
    frostedGlassFilter->Setter<FrostedGlassWeightsEdlTag>(FrostedGlassFilterParameters::weightsEdl);

    frostedGlassFilter->Setter<FrostedGlassBgRatesTag>(FrostedGlassFilterParameters::bgRates);
    frostedGlassFilter->Setter<FrostedGlassBgKBSTag>(FrostedGlassFilterParameters::bgKBS);
    frostedGlassFilter->Setter<FrostedGlassBgPosTag>(FrostedGlassFilterParameters::bgPos);
    frostedGlassFilter->Setter<FrostedGlassBgNegTag>(FrostedGlassFilterParameters::bgNeg);
    frostedGlassFilter->Setter<FrostedGlassRefractParamsTag>(FrostedGlassFilterParameters::refractParams);

    frostedGlassFilter->Setter<FrostedGlassSdParamsTag>(FrostedGlassFilterParameters::sdParams);
    frostedGlassFilter->Setter<FrostedGlassSdRatesTag>(FrostedGlassFilterParameters::sdRates);
    frostedGlassFilter->Setter<FrostedGlassSdKBSTag>(FrostedGlassFilterParameters::sdKBS);
    frostedGlassFilter->Setter<FrostedGlassSdPosTag>(FrostedGlassFilterParameters::sdPos);
    frostedGlassFilter->Setter<FrostedGlassSdNegTag>(FrostedGlassFilterParameters::sdNeg);

    frostedGlassFilter->Setter<FrostedGlassEnvLightParamsTag>(FrostedGlassFilterParameters::envLightParams);
    frostedGlassFilter->Setter<FrostedGlassEnvLightRatesTag>(FrostedGlassFilterParameters::envLightRates);
    frostedGlassFilter->Setter<FrostedGlassEnvLightKBSTag>(FrostedGlassFilterParameters::envLightKBS);
    frostedGlassFilter->Setter<FrostedGlassEnvLightPosTag>(FrostedGlassFilterParameters::envLightPos);
    frostedGlassFilter->Setter<FrostedGlassEnvLightNegTag>(FrostedGlassFilterParameters::envLightNeg);

    frostedGlassFilter->Setter<FrostedGlassEdLightParamsTag>(FrostedGlassFilterParameters::edLightParams);
    frostedGlassFilter->Setter<FrostedGlassEdLightAnglesTag>(FrostedGlassFilterParameters::edLightAngles);
    frostedGlassFilter->Setter<FrostedGlassEdLightDirTag>(FrostedGlassFilterParameters::edLightDir);
    frostedGlassFilter->Setter<FrostedGlassEdLightRatesTag>(FrostedGlassFilterParameters::edLightRates);
    frostedGlassFilter->Setter<FrostedGlassEdLightKBSTag>(FrostedGlassFilterParameters::edLightKBS);
    frostedGlassFilter->Setter<FrostedGlassEdLightPosTag>(FrostedGlassFilterParameters::edLightPos);
    frostedGlassFilter->Setter<FrostedGlassEdLightNegTag>(FrostedGlassFilterParameters::edLightNeg);
    return frostedGlassFilter;
}

std::shared_ptr<RSNGFrostedGlassEffect> CreateFrostedGlassEffect()
{
    auto shader = std::make_shared<RSNGFrostedGlassEffect>();
    shader->Setter<FrostedGlassEffectWeightsEmbossTag>(FrostedGlassEffectParameters::weightsEmboss);
    shader->Setter<FrostedGlassEffectWeightsEdlTag>(FrostedGlassEffectParameters::weightsEdl);

    shader->Setter<FrostedGlassEffectBgRatesTag>(FrostedGlassEffectParameters::bgRates);
    shader->Setter<FrostedGlassEffectBgKBSTag>(FrostedGlassEffectParameters::bgKBS);
    shader->Setter<FrostedGlassEffectBgPosTag>(FrostedGlassEffectParameters::bgPos);
    shader->Setter<FrostedGlassEffectBgNegTag>(FrostedGlassEffectParameters::bgNeg);
    shader->Setter<FrostedGlassEffectBgAlphaTag>(FrostedGlassEffectParameters::bgAlpha);
    shader->Setter<FrostedGlassEffectRefractParamsTag>(FrostedGlassEffectParameters::refractParams);

    shader->Setter<FrostedGlassEffectSdParamsTag>(FrostedGlassEffectParameters::sdParams);
    shader->Setter<FrostedGlassEffectSdRatesTag>(FrostedGlassEffectParameters::sdRates);
    shader->Setter<FrostedGlassEffectSdKBSTag>(FrostedGlassEffectParameters::sdKBS);
    shader->Setter<FrostedGlassEffectSdPosTag>(FrostedGlassEffectParameters::sdPos);
    shader->Setter<FrostedGlassEffectSdNegTag>(FrostedGlassEffectParameters::sdNeg);

    shader->Setter<FrostedGlassEffectEnvLightParamsTag>(FrostedGlassEffectParameters::envLightParams);
    shader->Setter<FrostedGlassEffectEnvLightRatesTag>(FrostedGlassEffectParameters::envLightRates);
    shader->Setter<FrostedGlassEffectEnvLightKBSTag>(FrostedGlassEffectParameters::envLightKBS);
    shader->Setter<FrostedGlassEffectEnvLightPosTag>(FrostedGlassEffectParameters::envLightPos);
    shader->Setter<FrostedGlassEffectEnvLightNegTag>(FrostedGlassEffectParameters::envLightNeg);

    shader->Setter<FrostedGlassEffectEdLightParamsTag>(FrostedGlassEffectParameters::edLightParams);
    shader->Setter<FrostedGlassEffectEdLightAnglesTag>(FrostedGlassEffectParameters::edLightAngles);
    shader->Setter<FrostedGlassEffectEdLightDirTag>(FrostedGlassEffectParameters::edLightDir);
    shader->Setter<FrostedGlassEffectEdLightRatesTag>(FrostedGlassEffectParameters::edLightRates);
    shader->Setter<FrostedGlassEffectEdLightKBSTag>(FrostedGlassEffectParameters::edLightKBS);
    shader->Setter<FrostedGlassEffectEdLightPosTag>(FrostedGlassEffectParameters::edLightPos);
    shader->Setter<FrostedGlassEffectEdLightNegTag>(FrostedGlassEffectParameters::edLightNeg);
    return shader;
}

std::shared_ptr<RSNGSDFEdgeLightEffect> CreateSDFEdgeLightEffect(float a)
{
    auto frameGradientMask = std::make_shared<Rosen::RSNGFrameGradientMask>();
    frameGradientMask->Setter<Rosen::FrameGradientMaskInnerBezierTag>(Rosen::Vector4f(0.0f, 0.0f, 0.0f, 0.0f));
    frameGradientMask->Setter<Rosen::FrameGradientMaskOuterBezierTag>(Rosen::Vector4f(0.0f, 0.0f, 0.0f, 0.0f));
    frameGradientMask->Setter<Rosen::FrameGradientMaskCornerRadiusTag>(0.0f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskInnerFrameWidthTag>(65535.0f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskOuterFrameWidthTag>(0.1f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskRectWHTag>(Rosen::Vector2f(1.5f, 0.3f));
    frameGradientMask->Setter<Rosen::FrameGradientMaskRectPosTag>(Rosen::Vector2f(0.5f, 0.5f));
    frameGradientMask->Setter<Rosen::FrameGradientMaskAxialFeatherStrengthTag>(1.0f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskAxialCenterTag>(0.5f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskAxialCoreWidthTag>(0.3f);
    frameGradientMask->Setter<Rosen::FrameGradientMaskAxialDirectionTag>(Rosen::Vector2f(0.0f, 1.0f));
    frameGradientMask->Setter<Rosen::FrameGradientMaskBoxAngleDegTag>(-45.0f);

    auto sdfEdgeLightEffect = std::make_shared<RSNGSDFEdgeLightEffect>();
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectSpreadFactorTag>(64.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectBloomIntensityCutoffTag>(a);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectLightMaxIntensityTag>(5.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBloomIntensityTag>(1.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectBloomFalloffPowTag>(2.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMinBorderWidthTag>(0.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthTag>(10.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectInnerBorderBloomWidthTag>(20.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthTag>(20.0f);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectColorTag>(Rosen::Vector3f(1.0f, 0.0f, 1.0f));
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectLightMaskTag>(
        std::static_pointer_cast<RSNGMaskBase>(frameGradientMask));
    return sdfEdgeLightEffect;
}

std::shared_ptr<RSNGShapeBase> CreateShape(RSNGEffectType type)
{
    auto it = creatorShape.find(type);
    return it != creatorShape.end() ? it->second() : nullptr;
}

std::shared_ptr<RSNGFrostedGlassBlurFilter> CreateFrostedGlassBlurFilter()
{
    auto filter = std::make_shared<RSNGFrostedGlassBlurFilter>();
    filter->Setter<FrostedGlassBlurRadiusTag>(40.f);
    filter->Setter<FrostedGlassBlurRadiusScaleKTag>(3.f);
    filter->Setter<FrostedGlassBlurRefractOutPxTag>(20.f);
    return filter;
}

std::shared_ptr<RSNGShapeBase> InitSDFRRectShape(RRect rrect)
{
    std::cout << "InitSDFRRectShape" << std::endl;
    auto rootShape = CreateShape(RSNGEffectType::SDF_RRECT_SHAPE);
    auto SdfRRectRootShape = std::static_pointer_cast<RSNGSDFRRectShape>(rootShape);
    SdfRRectRootShape->Setter<SDFRRectShapeRRectTag>(rrect);
    return rootShape;
}

std::shared_ptr<RSNGShapeBase> InitSDFUnionShape(
    std::shared_ptr<RSNGShapeBase> childShapeX, std::shared_ptr<RSNGShapeBase> childShapeY, float spacing)
{
    std::cout << "InitSDFUnionShape" << std::endl;
    auto rootShape = CreateShape(RSNGEffectType::SDF_SMOOTH_UNION_OP_SHAPE);
    auto sdfUnionRootShape = std::static_pointer_cast<RSNGSDFSmoothUnionOpShape>(rootShape);
    sdfUnionRootShape->Setter<SDFSmoothUnionOpShapeShapeXTag>(childShapeX);
    sdfUnionRootShape->Setter<SDFSmoothUnionOpShapeShapeYTag>(childShapeY);
    sdfUnionRootShape->Setter<SDFSmoothUnionOpShapeSpacingTag>(spacing);
    return rootShape;
}

std::shared_ptr<RSNGShapeBase> InitSDFDistortOpShape(
    std::shared_ptr<RSNGShapeBase> shape, Vector2f lu, Vector2f ru, Vector2f rb, Vector2f lb, Vector2f distortion)
{
    std::cout << "InitSDFDistortOpShape" << std::endl;
    auto rootShape = CreateShape(RSNGEffectType::SDF_DISTORT_OP_SHAPE);
    auto SdfTransformRootShape = std::static_pointer_cast<RSNGSDFDistortOpShape>(rootShape);
    SdfTransformRootShape->Setter<SDFDistortOpShapeLUCornerTag>(lu);
    SdfTransformRootShape->Setter<SDFDistortOpShapeRUCornerTag>(ru);
    SdfTransformRootShape->Setter<SDFDistortOpShapeRBCornerTag>(rb);
    SdfTransformRootShape->Setter<SDFDistortOpShapeLBCornerTag>(lb);
    SdfTransformRootShape->Setter<SDFDistortOpShapeBarrelDistortionTag>(
        Vector4f(distortion[0], distortion[0], distortion[1], distortion[1]));
    SdfTransformRootShape->Setter<SDFDistortOpShapeShapeTag>(shape);
    return rootShape;
}

std::shared_ptr<RSNGFilterBase> InitDistortionCollapseFilter(
    Vector2f lu, Vector2f ru, Vector2f rb, Vector2f lb, Vector2f distortion)
{
    std::cout << "InitDistortionCollapseFilter" << std::endl;
    auto distortionCollapseFilter = std::make_shared<RSNGDistortionCollapseFilter>();
    distortionCollapseFilter->Setter<DistortionCollapseLUCornerTag>(lu);
    distortionCollapseFilter->Setter<DistortionCollapseRUCornerTag>(ru);
    distortionCollapseFilter->Setter<DistortionCollapseRBCornerTag>(rb);
    distortionCollapseFilter->Setter<DistortionCollapseLBCornerTag>(lb);
    distortionCollapseFilter->Setter<DistortionCollapseBarrelDistortionTag>(
        Vector4f(distortion[0], distortion[0], distortion[1], distortion[1]));
    return distortionCollapseFilter;
}

std::shared_ptr<RSUIDirector> CreateRSUIDirector()
{
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    sptr<IRemoteObject> connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    auto rsUIContext = RSUIContextManager::MutableInstance().CreateRSUIContext(connectToRender);
    std::shared_ptr<RSUIDirector> rsUiDirector = OHOS::Rosen::RSUIDirector::Create(connectToRender, rsUIContext);
    return rsUiDirector;
}

class RenderServiceClientSDFDistortDemo {
public:
    RenderServiceClientSDFDistortDemo()
    {
        rsUiDirector_ = CreateRSUIDirector();
        if (rsUiDirector_ == nullptr) {
            std::cout << "Failed to create ui director!" << std::endl;
            return;
        }
        uiContext_ = rsUiDirector_->GetRSUIContext();
        if (uiContext_ == nullptr) {
            std::cout << "ui context is nullptr!" << std::endl;
            return;
        }

        if (!InitSurfaceNode()) {
            std::cout << "Failed to init surface node!" << std::endl;
            return;
        }

        if (!InitRootNode()) {
            std::cout << "Failed to init root node!" << std::endl;
            return;
        }

        if (!InitBackgroundNode()) {
            std::cout << "Failed to init background node!" << std::endl;
            return;
        }
        canvasNode_ = CreateDefaultCanvasNode();
        if (canvasNode_ == nullptr) {
            std::cout << "Failed to create canvasNode_!" << std::endl;
            return;
        }
        // flush transaction
        transaction_ = uiContext_->GetRSTransaction();
        if (transaction_ == nullptr) {
            std::cout << "rs transaction is nullptr" << std::endl;
            return;
        }

        transaction_->FlushImplicitTransaction();
        sleep(1);
        std::cout << "rs sdf effect demo initSuccess" << std::endl;
        initSuccess_ = true;
    }

    bool InitSurfaceNode()
    {
        if (rsUiDirector_ == nullptr) {
            return false;
        }
        RSSurfaceNodeConfig surfaceNodeConfig;
        surfaceNodeConfig.SurfaceNodeName = "sdf_effect_demo";
        RSSurfaceNodeType surfaceNodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
        std::cout << "RSSurfaceNode::Create" << std::endl;
        surfaceNode_ = RSSurfaceNode::Create(surfaceNodeConfig, surfaceNodeType, true, false, uiContext_);
        if (!surfaceNode_) {
            std::cout << "Failed to create surface node!" << std::endl;
            return false;
        }
        surfaceNode_->SetFrameGravity(Gravity::RESIZE_ASPECT_FILL);
        surfaceNode_->SetBounds(WINDOW_OFFSET, WINDOW_OFFSET, WINDOW_WIDTH, WINDOW_HEIGHT);
        surfaceNode_->SetFrame(WINDOW_OFFSET, WINDOW_OFFSET, WINDOW_WIDTH, WINDOW_HEIGHT);
        surfaceNode_->SetPositionZ(RSSurfaceNode::POINTER_WINDOW_POSITION_Z);
        surfaceNode_->SetBackgroundColor(SK_ColorWHITE);
        surfaceNode_->AttachToDisplay(screenId);
        rsUiDirector_->SetRSSurfaceNode(surfaceNode_);
        surfaceNodeInited_ = true;
        return true;
    }

    bool InitRootNode()
    {
        if (rsUiDirector_ == nullptr) {
            return false;
        }
        rootNode_ = RSRootNode::Create(false, false, uiContext_);
        if (rootNode_ == nullptr) {
            std::cout << "Failed to create root node!" << std::endl;
            return false;
        }
        rootNode_->SetBounds(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        rootNode_->SetFrame(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        rsUiDirector_->SetRSRootNode(rootNode_->ReinterpretCastTo<RSRootNode>());
        rootNodeInited_ = true;
        return true;
    }

    bool InitBackgroundNode()
    {
        if (rootNode_ == nullptr) {
            return false;
        }
        backgroundNode_ = RSCanvasNode::Create(false, false, uiContext_);
        if (backgroundNode_ == nullptr) {
            std::cout << "Failed to create background node" << std::endl;
            return false;
        }
        backgroundNode_->SetBounds(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        backgroundNode_->SetFrame(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        backgroundNode_->SetBgImageWidth(WINDOW_WIDTH);
        backgroundNode_->SetBgImageHeight(WINDOW_HEIGHT);

        std::shared_ptr<Media::PixelMap> bgPixelMap =
            DecodePixelMap(DEFAULT_IMAGE_PATH, Media::AllocatorType::SHARE_MEM_ALLOC);
        rosenImage_ = std::make_shared<Rosen::RSImage>();
        rosenImage_->SetPixelMap(bgPixelMap);
        backgroundNode_->SetBgImage(rosenImage_);
        rootNode_->AddChild(backgroundNode_, -1);
        return true;
    }

    ~RenderServiceClientSDFDistortDemo() noexcept
    {
        if (surfaceNodeInited_) {
            surfaceNode_->DetachToDisplay(screenId);
        }
        if (initSuccess_ && transaction_ != nullptr) {
            transaction_->FlushImplicitTransaction();
        }
    }

    RSCanvasNode::SharedPtr CreateCanvasNode(int offsetX, int offsetY, int width, int height)
    {
        auto canvasNode = RSCanvasNode::Create(false, false, uiContext_);
        if (canvasNode == nullptr) {
            return nullptr;
        }
        canvasNode->SetBounds(offsetX, offsetY, width, height);
        canvasNode->SetFrame(offsetX, offsetY, width, height);
        canvasNode->SetClipToBounds(true);
        return canvasNode;
    }

    RSCanvasNode::SharedPtr CreateDefaultCanvasNode()
    {
        auto canvasNode = CreateCanvasNode(CANVAS_OFFSET_X, CANVAS_OFFSET_Y, CANVAS_WIDTH, CANVAS_HEIGHT);
        if (canvasNode == nullptr) {
            return nullptr;
        }
        canvasNode->SetShadowRadius(50.0f);
        canvasNode->SetShadowElevation(60.0f);
        canvasNode->SetShadowColor(0xFF00FF00);
        canvasNode->SetOverlayNGShader(CreateSDFEdgeLightEffect(-1.0f));
        return canvasNode;
    }

    RSEffectNode::SharedPtr CreateDefaultEffectNode()
    {
        auto effectNode = RSEffectNode::Create(false, false, uiContext_);
        if (effectNode == nullptr) {
            return nullptr;
        }
        effectNode->SetBounds(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        effectNode->SetFrame(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
        effectNode->SetBackgroundNGFilter(CreateFrostedGlassBlurFilter());
        effectNode->SetClipToBounds(true);
        return effectNode;
    }

    void TestPixelmapShapeWithDistort()
    {
        if (!initSuccess_) {
            std::cout << "rs sdf effect demo init failed, can't run" << std::endl;
            return;
        }
        rootNode_->AddChild(canvasNode_, -1);
        auto rRectShapeA = InitSDFRRectShape(RRECT_PARAMS[1]);
        auto rRectShapeB = InitSDFRRectShape(RRECT_PARAMS[2]);
        auto unionShape = InitSDFUnionShape(rRectShapeA, rRectShapeB, 0.0f);
        auto distortShapeStart = InitSDFDistortOpShape(unionShape, LU_CORNER_SEQ[0], RU_CORNER_SEQ[0],
            RB_CORNER_SEQ[0], LB_CORNER_SEQ[0], BARREL_DISTORTION_SEQ[0]);
        canvasNode_->SetSDFShape(distortShapeStart);
        canvasNode_->SetMaterialNGFilter(CreateDefaultFrostedGlassFilter());
        transaction_->FlushImplicitTransaction();
        rsUiDirector_->SendMessages();
        rsUiDirector_->FlushModifier();
        std::cout << "test distort success update" << std::endl;
        sleep(1);
        RSAnimationTimingProtocol protocol;
        auto timingCurve = RSAnimationTimingCurve::LINEAR;
        protocol.SetDuration(ANIM_DURATION);
        RSNode::OpenImplicitAnimation(uiContext_, protocol, timingCurve, [this]() {
            std::cout << "animation finish callback" << std::endl;
        });
        for (size_t index = 1; index < BARREL_DISTORTION_SEQ.size(); index++) {
            auto distortShapeNow = InitSDFDistortOpShape(unionShape, LU_CORNER_SEQ[index], RU_CORNER_SEQ[index],
                RB_CORNER_SEQ[index], LB_CORNER_SEQ[index], BARREL_DISTORTION_SEQ[index]);
            RSNode::AddDurationKeyFrame(uiContext_, 100, timingCurve, [&]() {
                canvasNode_->SetSDFShape(distortShapeNow);
            });
        }
        RSNode::CloseImplicitAnimation(uiContext_);
        transaction_->FlushImplicitTransaction();
        sleep(5);
        std::cout << "TestPixelmapShapeWithDistort end" << std::endl;
    }

    // EffectNode + DistortShape + MaterialShader + Shadow + EdgeLight + Animation
    void TestPixelmapShapeWithDistortEC()
    {
        if (!initSuccess_) {
            std::cout << "rs sdf effect demo init failed, can't run" << std::endl;
            return;
        }

        // create effectNode
        auto effectNode = CreateDefaultEffectNode();
        if (effectNode == nullptr) {
            std::cout << "Failed to create effect node!" << std::endl;
            return;
        }
        rootNode_->AddChild(effectNode, -1);
        auto rRectShape = InitSDFRRectShape(RRECT_PARAMS[0]);
        auto distortShapeStart = InitSDFDistortOpShape(rRectShape, LU_CORNER_SEQ[0], RU_CORNER_SEQ[0],
            RB_CORNER_SEQ[0], LB_CORNER_SEQ[0], BARREL_DISTORTION_SEQ[0]);
        canvasNode_->SetSDFShape(distortShapeStart);
        canvasNode_->SetMaterialShader(CreateFrostedGlassEffect());
        effectNode->AddChild(canvasNode_, -1);

        transaction_->FlushImplicitTransaction();
        rsUiDirector_->SendMessages();
        rsUiDirector_->FlushModifier();
        std::cout << "test distort success update" << std::endl;
        sleep(1);

        RSAnimationTimingProtocol protocol;
        auto timingCurve = RSAnimationTimingCurve::LINEAR;
        protocol.SetDuration(ANIM_DURATION);
        RSNode::OpenImplicitAnimation(uiContext_, protocol, timingCurve, [this]() {
            std::cout << "animation finish callback" << std::endl;
        });
        for (size_t index = 1; index < BARREL_DISTORTION_SEQ.size(); index++) {
            auto distortShapeNow = InitSDFDistortOpShape(rRectShape, LU_CORNER_SEQ[index], RU_CORNER_SEQ[index],
                RB_CORNER_SEQ[index], LB_CORNER_SEQ[index], BARREL_DISTORTION_SEQ[index]);
            RSNode::AddDurationKeyFrame(uiContext_, 100, timingCurve, [&]() {
                canvasNode_->SetSDFShape(distortShapeNow);
            });
        }
        RSNode::CloseImplicitAnimation(uiContext_);
        transaction_->FlushImplicitTransaction();
        sleep(5);
        std::cout << "TestPixelmapShapeWithDistortEC end" << std::endl;
    }

    // EffectNode + DistortFilter + DistortShape + MaterialShader + Shadow + EdgeLight + Animation
    void TestPixelmapShapeWithDistortECMixed()
    {
        if (!initSuccess_) {
            std::cout << "rs sdf effect demo init failed, can't run" << std::endl;
            return;
        }
        // create effectNode
        auto effectNode = CreateDefaultEffectNode();
        if (effectNode == nullptr) {
            std::cout << "Failed to create effect node!" << std::endl;
            return;
        }
        rootNode_->AddChild(effectNode, -1);
        canvasNode_->SetClipToBounds(false);
        auto rRectShape = InitSDFRRectShape(RRECT_PARAMS[0]);
        auto distortShapeStart = InitSDFDistortOpShape(rRectShape, LU_CORNER_SEQ[0], RU_CORNER_SEQ[0], RB_CORNER_SEQ[0],
            LB_CORNER_SEQ[0], BARREL_DISTORTION_SEQ[0]);
        auto distortFilterStart = InitDistortionCollapseFilter(
            LU_CORNER_SEQ[0], RU_CORNER_SEQ[0], RB_CORNER_SEQ[0], LB_CORNER_SEQ[0], BARREL_DISTORTION_SEQ[0]);
        canvasNode_->SetSDFShape(distortShapeStart);
        canvasNode_->SetMaterialShader(CreateFrostedGlassEffect());
        canvasNode_->SetForegroundNGFilter(distortFilterStart);
        effectNode->AddChild(canvasNode_, -1);

        transaction_->FlushImplicitTransaction();
        rsUiDirector_->SendMessages();
        rsUiDirector_->FlushModifier();
        std::cout << "test distort success update" << std::endl;
        sleep(1);

        RSAnimationTimingProtocol protocol;
        auto timingCurve = RSAnimationTimingCurve::LINEAR;
        protocol.SetDuration(ANIM_DURATION);
        RSNode::OpenImplicitAnimation(
            uiContext_, protocol, timingCurve, [this]() { std::cout << "animation finish callback" << std::endl; });
        for (size_t index = 1; index < BARREL_DISTORTION_SEQ.size(); index++) {
            auto distortShapeNow = InitSDFDistortOpShape(rRectShape, LU_CORNER_SEQ[index], RU_CORNER_SEQ[index],
                RB_CORNER_SEQ[index], LB_CORNER_SEQ[index], BARREL_DISTORTION_SEQ[index]);
            auto distortFilterNow = InitDistortionCollapseFilter(LU_CORNER_SEQ[index], RU_CORNER_SEQ[index],
                RB_CORNER_SEQ[index], LB_CORNER_SEQ[index], BARREL_DISTORTION_SEQ[index]);
            RSNode::AddDurationKeyFrame(uiContext_, 100.f, timingCurve, [&]() {
                canvasNode_->SetSDFShape(distortShapeNow);
                canvasNode_->SetForegroundNGFilter(distortFilterNow);
            });
        }
        RSNode::CloseImplicitAnimation(uiContext_);
        transaction_->FlushImplicitTransaction();
        sleep(WAIT_TIME);
        std::cout << "TestPixelmapShapeWithDistortECMixed end" << std::endl;
    }

    // ChildrenNode + DistortFilter + DistortShape + SyncRect + MaterialFilter + Shadow
    void TestDistortFilterWithChildNode()
    {
        if (!initSuccess_) {
            std::cout << "rs sdf effect demo init failed, can't run" << std::endl;
            return;
        }
        canvasNode_->SetCornerRadius(50.0f);
        canvasNode_->SetClipToBounds(false);
        rootNode_->AddChild(canvasNode_, -1);
        // innerShape auto sync form renderNode
        auto distortShape = InitSDFDistortOpShape(nullptr, LU_CORNER_SEQ[10], RU_CORNER_SEQ[10], RB_CORNER_SEQ[10],
            LB_CORNER_SEQ[10], BARREL_DISTORTION_SEQ[10]);
        auto distortFilter = InitDistortionCollapseFilter(
            LU_CORNER_SEQ[10], RU_CORNER_SEQ[10], RB_CORNER_SEQ[10], LB_CORNER_SEQ[10], BARREL_DISTORTION_SEQ[10]);
        canvasNode_->SetMaterialNGFilter(CreateDefaultFrostedGlassFilter());
        canvasNode_->SetSDFShape(distortShape);
        canvasNode_->SetForegroundNGFilter(distortFilter);

        // test childe Node
        auto childNode = RSCanvasNode::Create(false, false, uiContext_);
        childNode->SetClipToBounds(true);
        if (childNode == nullptr) {
            std::cout << "Failed to create grandchild node!" << std::endl;
            return;
        }
        childNode->SetBounds(50.0f, 50.0f, CANVAS_WIDTH - 100.0f, CANVAS_HEIGHT - 100.0f);
        childNode->SetFrame(50.0f, 50.0f, CANVAS_WIDTH - 100.0f, CANVAS_HEIGHT - 100.0f);
        childNode->SetBackgroundColor(0xFF00FF00);
        canvasNode_->AddChild(childNode, -1);

        transaction_->FlushImplicitTransaction();
        rsUiDirector_->SendMessages();
        rsUiDirector_->FlushModifier();
        sleep(WAIT_TIME);
        std::cout << "TestDistortShpeWithChildNode end" << std::endl;
    }

    void Run1()
    {
        TestPixelmapShapeWithDistort();
    }

    void Run2()
    {
        TestPixelmapShapeWithDistortEC();
    }

private:
    std::shared_ptr<RSUIDirector> rsUiDirector_;
    std::shared_ptr<RSUIContext> uiContext_;
    std::shared_ptr<RSTransactionHandler> transaction_;
    std::shared_ptr<RSSurfaceNode> surfaceNode_;
    std::shared_ptr<RSNode> rootNode_;
    std::shared_ptr<Rosen::RSImage> rosenImage_;
    RSCanvasNode::SharedPtr backgroundNode_;
    RSCanvasNode::SharedPtr canvasNode_;
    bool initSuccess_ = false;
    bool surfaceNodeInited_ = false;
    bool rootNodeInited_ = false;
};
} // namespace

int main()
{
    {
        RenderServiceClientSDFDistortDemo demo;
        demo.TestDistortFilterWithChildNode();
    }
    return 0;
}