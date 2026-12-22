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

#include "ani_effect_kit_utils.h"
#include "ani_filter.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>

#include "effect_errors.h"
#include "effect_image_chain.h"
#include "effect_types.h"
#include "effect_utils.h"
#include "effect/shader_effect.h"
#include "filter_napi.h"
#include "interop_js/arkts_esvalue.h"
#include "interop_js/arkts_interop_js_api.h"
#include "interop_js/hybridgref_ani.h"
#include "interop_js/hybridgref_napi.h"
#include "pixel_map.h"

namespace OHOS {
namespace Rosen {

AniFilter::AniFilter()
{
    EFFECT_LOG_I("AniFilter constructor");
}

AniFilter::~AniFilter()
{
    EFFECT_LOG_I("AniFilter destructor");
}

static const std::string ANI_CLASS_FILTER = "@ohos.effectKit.effectKit.FilterInternal";

std::shared_ptr<Media::PixelMap> AniFilter::GetDstPixelMap()
{
    return dstPixelMap_;
}

std::shared_ptr<Media::PixelMap> AniFilter::GetSrcPixelMap()
{
    return srcPixelMap_;
}

DrawingError AniFilter::Render(bool forceCPU)
{
    // Snapshot the custom tag under its lock, then render without it (same pattern as the
    // NAPI-side FilterNapi::Render(bool))
    uint32_t tagId = 0;
    std::string tagName;
    {
        std::lock_guard<std::mutex> lock(tagStatsMutex_);
        tagId = customTagId_;
        tagName = customTagName_;
    }
    return Render(forceCPU, tagId, tagName);
}

DrawingError AniFilter::Render(bool forceCPU, uint32_t tagId, const std::string& tagName)
{
    EffectImageRender imageRender;
    // Snapshot under the lock, render without it: concurrent AddNextFilter is never blocked by the
    // render itself, and the in-flight render keeps the filter list as of its start (same pattern
    // as the NAPI-side FilterNapi::Render)
    std::vector<std::shared_ptr<EffectImageFilter>> effectFilters;
    {
        std::lock_guard<std::mutex> lock(effectFilterMutex_);
        effectFilters = effectFilters_;
    }
    std::string effectiveTagName = tagName;
    if (effectiveTagName.empty()) {
        effectiveTagName = GetDefaultTagName();
    }
    // Statistics land in a local string and are published under tagStatsMutex_ afterwards, so a
    // concurrent GetGpuMemoryStatistics never races the in-flight render writes
    std::string gpuMemoryStatistics;
    auto error = imageRender.Render(srcPixelMap_, effectFilters, forceCPU, dstPixelMap_,
        tagId, effectiveTagName, &gpuMemoryStatistics);
    {
        std::lock_guard<std::mutex> lock(tagStatsMutex_);
        gpuMemoryStatistics_ = std::move(gpuMemoryStatistics);
    }
    return error;
}

void AniFilter::AddNextFilter(std::shared_ptr<EffectImageFilter> filter, const std::string& filterType)
{
    // Short critical section only: the render takes this mutex just to copy a snapshot, so adding a
    // filter never waits for an in-flight render to finish
    std::lock_guard<std::mutex> lock(effectFilterMutex_);
    effectFilters_.emplace_back(filter);
    if (std::find(filterTypeNames_.begin(), filterTypeNames_.end(), filterType) == filterTypeNames_.end()) {
        filterTypeNames_.emplace_back(filterType);
    }
}

std::string AniFilter::GetDefaultTagName() const
{
    // Read side of the shared lock domain: AddNextFilter may run concurrently on another JS worker
    std::lock_guard<std::mutex> lock(effectFilterMutex_);
    if (filterTypeNames_.empty()) {
        return "";
    }
    std::string tagName;
    for (const auto& type : filterTypeNames_) {
        if (!tagName.empty()) {
            tagName += "+";
        }
        tagName += type;
    }
    return tagName;
}

ani_object AniFilter::Blur(ani_env* env, ani_object obj, ani_double param)
{
    Drawing::TileMode tileMode = Drawing::TileMode::DECAL;
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    float radius = 0.0f;
    if (param >= 0) {
        radius = static_cast<float>(param);
    }
    auto blur = EffectImageFilter::Blur(radius, tileMode);
    aniFilter->AddNextFilter(blur, FILTER_TYPE_BLUR);

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), "l:", reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Grayscale(ani_env* env, ani_object obj)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    auto grayscale = EffectImageFilter::Grayscale();
    aniFilter->AddNextFilter(grayscale, FILTER_TYPE_GRAYSCALE);

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::GetEffectPixelMap(ani_env* env, ani_object obj, ani_boolean useCpuRender)
{
    AniFilter* thisFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    bool forceCpu = useCpuRender;
    if (!thisFilter) {
        EFFECT_LOG_E("thisFilter is null");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (thisFilter->Render(forceCpu) != DrawingError::ERR_OK) {
        EFFECT_LOG_E("Render error");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    return Media::PixelMapTaiheAni::CreateEtsPixelMap(env, thisFilter->GetDstPixelMap());
}

ani_object AniFilter::CreateEffect(ani_env* env, ani_object para)
{
    auto aniFilter = std::make_unique<AniFilter>();

    auto pixelMap = OHOS::Media::PixelMapTaiheAni::GetNativePixelMap(env, para);
    if (!pixelMap) {
        EFFECT_LOG_E("AniFilter: pixelMap is null");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    aniFilter->srcPixelMap_ = pixelMap;

    static const char* className = ANI_CLASS_FILTER.c_str();
    const char* methodSig = "l:";
    ani_object result = AniEffectKitUtils::CreateAniObject(
        env, className, methodSig, reinterpret_cast<ani_long>(aniFilter.get()));
    ani_boolean resultIsUndefined = ANI_TRUE;
    if (env->Reference_IsUndefined(result, &resultIsUndefined) == ANI_OK && !resultIsUndefined) {
        (void)aniFilter.release();
    }
    return result;
}

ani_object AniFilter::Blur(ani_env* env, ani_object obj, ani_double param, ani_enum_item enumItem)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    float radius = 0.0f;
    if (param >= 0) {
        radius = static_cast<float>(param);
    }

    ani_size enumIndex;
    if (env->EnumItem_GetIndex(enumItem, &enumIndex) != ANI_OK) {
        EFFECT_LOG_E("get enume item index failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    Drawing::TileMode tileMode = static_cast<Drawing::TileMode>(enumIndex);

    auto blur = EffectImageFilter::Blur(radius, tileMode);
    aniFilter->AddNextFilter(blur, FILTER_TYPE_BLUR);

    return AniEffectKitUtils::CreateAniObject(env, ANI_CLASS_FILTER.c_str(), nullptr,
        reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Brightness(ani_env* env, ani_object obj, ani_double param)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    float bright = 0.0f;
    if (param >= 0.0 && param <= 1.0) {
        bright = static_cast<float>(param);
    }

    auto brightness = EffectImageFilter::Brightness(bright);
    aniFilter->AddNextFilter(brightness, FILTER_TYPE_BRIGHTNESS);

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Invert(ani_env* env, ani_object obj)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    auto invert = EffectImageFilter::Invert();
    aniFilter->AddNextFilter(invert, FILTER_TYPE_INVERT);

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::SetColorMatrix(ani_env* env, ani_object obj, ani_object arrayObj)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    ani_int length;
    if (ANI_OK != env->Object_GetPropertyByName_Int(arrayObj, "length", &length)) {
        EFFECT_LOG_E("get stretchSizes length failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    Drawing::ColorMatrix colorMatrix;
    constexpr int matrixLen = Drawing::ColorMatrix::MATRIX_SIZE;
    float matrix[matrixLen] = { 0 };
    for (int i = 0; i < static_cast<int>(length) && i < matrixLen; ++i) {
        ani_double val;
        ani_ref ref;
        if (ANI_OK != env->Object_CallMethodByName_Ref(arrayObj, "$_get", "i:Y", &ref, (ani_int)i) ||
            ANI_OK != env->Object_CallMethodByName_Double(static_cast<ani_object>(ref), "toDouble", ":d", &val)) {
            EFFECT_LOG_E("Object_CallMethodByName_Ref or Object_CallMethodByName_Double failed");
            return AniEffectKitUtils::CreateAniUndefined(env);
        }
        matrix[i] = static_cast<float>(val);
    }
    colorMatrix.SetArray(matrix);

    auto applyColorMatrix = EffectImageFilter::ApplyColorMatrix(colorMatrix);
    aniFilter->AddNextFilter(applyColorMatrix, FILTER_TYPE_SET_COLOR_MATRIX);

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

static bool GetDoubleProperty(ani_env* env, ani_object obj, const char* name, double& value)
{
    auto isValid = [](ani_double v) {
        return std::isfinite(v) &&
            std::abs(v) <= static_cast<double>(std::numeric_limits<float>::max());
    };
    ani_double primitiveVal = 0.0;
    if (env->Object_GetPropertyByName_Double(obj, name, &primitiveVal) == ANI_OK) {
        if (!isValid(primitiveVal)) {
            return false;
        }
        value = primitiveVal;
        return true;
    }
    // Optional double fields are boxed references in static ArkTS; read as ref then call toDouble()
    ani_ref ref {};
    if (env->Object_GetPropertyByName_Ref(obj, name, &ref) != ANI_OK) {
        return false;
    }
    ani_boolean isUndefined = ANI_TRUE;
    env->Reference_IsUndefined(ref, &isUndefined);
    if (isUndefined) {
        return false;
    }
    ani_double boxedVal = 0.0;
    if (env->Object_CallMethodByName_Double(static_cast<ani_object>(ref), "toDouble", ":d", &boxedVal) != ANI_OK ||
        !isValid(boxedVal)) {
        return false;
    }
    value = boxedVal;
    return true;
}

static bool GetObjectProperty(ani_env* env, ani_object obj, const char* name, ani_object& value)
{
    ani_ref ref {};
    if (env->Object_GetPropertyByName_Ref(obj, name, &ref) != ANI_OK) {
        return false;
    }
    ani_boolean isUndefined = ANI_TRUE;
    env->Reference_IsUndefined(ref, &isUndefined);
    if (isUndefined) {
        return false;
    }
    value = static_cast<ani_object>(ref);
    return true;
}

static void ParsePoint(ani_env* env, ani_object val, Drawing::PointF& point)
{
    double x = 0.0;
    double y = 0.0;
    if (!GetDoubleProperty(env, val, "x", x)) {
        x = 0.0;
    }
    if (!GetDoubleProperty(env, val, "y", y)) {
        y = 0.0;
    }
    point.Set(static_cast<float>(x), static_cast<float>(y));
}

static void ParseColor(ani_env* env, ani_object val, Drawing::Color& color)
{
    auto getChannel = [env, val](const char* name, double& result) -> bool {
        ani_int intVal = 0;
        if (env->Object_GetPropertyByName_Int(val, name, &intVal) == ANI_OK) {
            result = static_cast<double>(intVal);
            return true;
        }
        return GetDoubleProperty(env, val, name, result);
    };
    double r = 0.0;
    double g = 0.0;
    double b = 0.0;
    double a = 0.0;
    if (!getChannel("red", r) || !getChannel("green", g) ||
        !getChannel("blue", b) || !getChannel("alpha", a)) {
        EFFECT_LOG_E("ParseColor object property parse fail");
        return;
    }
    auto clampChannel = [](double v) -> uint32_t {
        return static_cast<uint32_t>(std::clamp(std::round(v), 0.0, 255.0));
    };
    color.SetRgb(clampChannel(r), clampChannel(g), clampChannel(b), clampChannel(a));
}

static ShadowOptions ParseShadowOptions(ani_env* env, ani_object val)
{
    ShadowOptions options;
    if (val == nullptr) {
        return options;
    }

    double radius = 0.0;
    if (GetDoubleProperty(env, val, "radius", radius)) {
        options.radius = std::max(0.0f, static_cast<float>(radius));
    }

    ani_object lightDir = nullptr;
    if (GetObjectProperty(env, val, "lightDirection", lightDir)) {
        ParsePoint(env, lightDir, options.lightDirection);
    }

    double shadowDistance = 0.0;
    if (GetDoubleProperty(env, val, "shadowDistance", shadowDistance)) {
        options.shadowDistance = std::max(0.0f, static_cast<float>(shadowDistance));
    }

    ani_object colorVal = nullptr;
    if (GetObjectProperty(env, val, "color", colorVal)) {
        ParseColor(env, colorVal, options.color);
    }

    return options;
}

static HalftoneParam ParseHalftoneParam(ani_env* env, ani_object val, bool& ok)
{
    ok = false;
    HalftoneParam params;
    if (val == nullptr) {
        return params;
    }
    double gridSize = 0.0;
    if (!GetDoubleProperty(env, val, "gridSize", gridSize)) {
        return params;
    }
    params.gridSize = std::max(3.0f, static_cast<float>(gridSize));

    double maxRadiusRatio = 1.0;
    if (GetDoubleProperty(env, val, "maxRadiusRatio", maxRadiusRatio)) {
        params.maxRadiusRatio = std::clamp(static_cast<float>(maxRadiusRatio), 0.0f, 1.0f);
    }
    double lumCoeff = 0.0;
    if (GetDoubleProperty(env, val, "lumCoeff", lumCoeff)) {
        params.lumCoeff = std::max(0.0f, static_cast<float>(lumCoeff));
    }
    double colorWidthRatio = 0.5;
    if (GetDoubleProperty(env, val, "colorWidthRatio", colorWidthRatio)) {
        params.colorWidthRatio = std::clamp(static_cast<float>(colorWidthRatio), 0.0f, 1.0f);
    }
    double saturation = 1.0;
    if (GetDoubleProperty(env, val, "saturation", saturation)) {
        params.saturation = std::clamp(static_cast<float>(saturation), 0.0f, 1.0f);
    }
    double smoothness = 0.0;
    if (GetDoubleProperty(env, val, "smoothness", smoothness)) {
        params.smoothness = std::max(0.0f, static_cast<float>(smoothness));
    }
    double angle = 0.0;
    if (GetDoubleProperty(env, val, "angle", angle)) {
        params.angle = static_cast<float>(angle);
    }
    ok = true;
    return params;
}


namespace {
bool GetPointProperty(ani_env* env, ani_object obj, const char* name, Vector2f& out)
{
    ani_ref ref = nullptr;
    if (env->Object_GetPropertyByName_Ref(obj, name, &ref) != ANI_OK || ref == nullptr) {
        return false;
    }
    ani_object pointObj = static_cast<ani_object>(ref);
    // ETS Point.x/y are optional: an absent coordinate defaults to 0
    auto getCoordinate = [env, pointObj](const char* coordName, double& coord) {
        ani_ref coordRef = nullptr;
        if (env->Object_GetPropertyByName_Ref(pointObj, coordName, &coordRef) != ANI_OK) {
            return false;
        }
        ani_boolean isUndefined = ANI_TRUE;
        env->Reference_IsUndefined(coordRef, &isUndefined);
        if (isUndefined == ANI_TRUE) {
            coord = 0.0;
            return true;
        }
        ani_double value = 0.0;
        if (env->Object_GetPropertyByName_Double(pointObj, coordName, &value) != ANI_OK || !std::isfinite(value)) {
            return false;
        }
        coord = value;
        return true;
    };
    double x = 0.0;
    double y = 0.0;
    if (!getCoordinate("x", x) || !getCoordinate("y", y)) {
        return false;
    }
    out = Vector2f(static_cast<float>(x), static_cast<float>(y));
    return true;
}

// shared double-based param getter; GE params members are float, cast at assignment.
// values beyond the float range are rejected to keep the narrowing cast well defined
bool GetFloatParam(ani_env* env, ani_object obj, const char* name, float& out)
{
    double value = 0.0;
    if (!GetDoubleProperty(env, obj, name, value)) {
        return false;
    }
    if (std::abs(value) > static_cast<double>(std::numeric_limits<float>::max())) {
        return false;
    }
    out = static_cast<float>(value);
    return true;
}

bool ParseEmbossParams(ani_env* env, ani_double outlineWidth, ani_object embossParam,
    std::shared_ptr<Drawing::GEStickerEmbossFilterParams>& params)
{
    params = std::make_shared<Drawing::GEStickerEmbossFilterParams>();
    if (params == nullptr) {
        return false;
    }
    params->outlineWidth = static_cast<float>(outlineWidth);
    // API-level edgeLightIntensity + edgeDarkIntensity are packed into the Vector2f pair
    float edgeLightIntensity = 0.0f;
    float edgeDarkIntensity = 0.0f;
    if (!GetFloatParam(env, embossParam, "refractionRate", params->refractionRate) ||
        !GetFloatParam(env, embossParam, "dirIntensity", params->dirIntensity) ||
        !GetFloatParam(env, embossParam, "edgeLightWidth", params->edgeLightWidth) ||
        !GetFloatParam(env, embossParam, "edgeLightFeatherRate", params->edgeLightFeatherRate) ||
        !GetFloatParam(env, embossParam, "edgeLightIntensity", edgeLightIntensity) ||
        !GetFloatParam(env, embossParam, "edgeDarkIntensity", edgeDarkIntensity) ||
        !GetPointProperty(env, embossParam, "spotLightCenter", params->spotLightCenter) ||
        !GetFloatParam(env, embossParam, "spotLightIntensity", params->spotLightIntensity) ||
        !GetFloatParam(env, embossParam, "specPow", params->specPow) ||
        !GetFloatParam(env, embossParam, "specIntensity", params->specIntensity)) {
        return false;
    }
    params->edgeLightIntensity = Vector2f(edgeLightIntensity, edgeDarkIntensity);
    return true;
}

bool ParseIridescenceParams(ani_env* env, ani_object iridescenceParam,
    std::shared_ptr<Drawing::GEStickerLaserShaderParams>& params)
{
    params = std::make_shared<Drawing::GEStickerLaserShaderParams>();
    if (params == nullptr) {
        return false;
    }
    return GetFloatParam(env, iridescenceParam, "frequency", params->frequency) &&
        GetPointProperty(env, iridescenceParam, "direction", params->direction) &&
        GetFloatParam(env, iridescenceParam, "progress", params->progress);
}

// reuses the file-level ParseShadowOptions(ShadowOptions&); a shadow with zero radius covers
// nothing, and absent fields fall back to the ShadowOptions defaults like outline/halftone
void FillLaserShadowParams(ani_env* env, ani_object shadowOptions,
    const std::shared_ptr<Drawing::GEStickerLaserShaderParams>& params)
{
    if (shadowOptions == nullptr) {
        return;
    }
    ShadowOptions options = ParseShadowOptions(env, shadowOptions);
    params->elevationShadowRadius = options.radius;
    params->shadowDistance = options.shadowDistance;
    params->lightDir = Vector2f(options.lightDirection.GetX(), options.lightDirection.GetY());
    constexpr float rgbaColorMax = 255.0f;
    params->elevationShadowColor = Vector4f(options.color.GetRed() / rgbaColorMax,
        options.color.GetGreen() / rgbaColorMax, options.color.GetBlue() / rgbaColorMax,
        options.color.GetAlpha() / rgbaColorMax);
}
} // namespace

ani_object AniFilter::Outline(ani_env* env, ani_object obj, ani_double outlineWidth, ani_object shadowOptions)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("AniFilter Outline GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (!std::isfinite(outlineWidth)) {
        EFFECT_LOG_E("AniFilter Outline outlineWidth is invalid, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }
    if (outlineWidth < 0.0) {
        EFFECT_LOG_I("AniFilter Outline outlineWidth is negative, clamp to 0");
        outlineWidth = 0.0;
    }
    float width = static_cast<float>(outlineWidth);
    ShadowOptions options = ParseShadowOptions(env, shadowOptions);
    auto outline = EffectImageFilter::Outline(width, options);
    if (outline != nullptr) {
        aniFilter->AddNextFilter(outline, FILTER_TYPE_OUTLINE);
    }
    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Halftone(ani_env* env, ani_object obj, ani_object halftoneParam,
    ani_double outlineWidth, ani_object shadowOptions)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("AniFilter Halftone GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    bool paramOk = false;
    HalftoneParam params = ParseHalftoneParam(env, halftoneParam, paramOk);
    if (!paramOk) {
        EFFECT_LOG_E("AniFilter Halftone parse halftoneParam fail, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }
    float width = (std::isfinite(outlineWidth) && outlineWidth >= 0.0)
        ? static_cast<float>(outlineWidth) : 0.0f;
    ShadowOptions options = ParseShadowOptions(env, shadowOptions);
    auto halftone = EffectImageFilter::Halftone(params, width, options);
    if (halftone != nullptr) {
        aniFilter->AddNextFilter(halftone, FILTER_TYPE_HALFTONE);
    }
    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Emboss(ani_env* env, ani_object obj, ani_double outlineWidth, ani_object embossParam)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    if (!std::isfinite(outlineWidth) || outlineWidth < 0.0) {
        EFFECT_LOG_E("AniFilter::Emboss outlineWidth is invalid, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }

    std::shared_ptr<Drawing::GEStickerEmbossFilterParams> params;
    if (!ParseEmbossParams(env, outlineWidth, embossParam, params)) {
        EFFECT_LOG_E("AniFilter::Emboss parse embossParam fail, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }

    // the sticker is the effect chain input image, supplied by EffectImageChain on apply
    auto emboss = EffectImageFilter::StickerEmboss(params);
    if (emboss != nullptr) {
        aniFilter->AddNextFilter(emboss, FILTER_TYPE_EMBOSS);
    }

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::Iridescence(ani_env* env, ani_object obj, ani_object iridescenceParam,
    ani_double outlineWidth, ani_object shadowOptions)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    std::shared_ptr<Drawing::GEStickerLaserShaderParams> params;
    if (!ParseIridescenceParams(env, iridescenceParam, params)) {
        EFFECT_LOG_E("AniFilter::Iridescence parse iridescenceParam fail, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }
    if (!std::isfinite(outlineWidth) || outlineWidth < 0.0) {
        EFFECT_LOG_E("AniFilter::Iridescence outlineWidth is invalid, skip this filter");
        return AniEffectKitUtils::CreateAniObject(
            env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
    }
    params->outlineWidth = static_cast<float>(outlineWidth);
    FillLaserShadowParams(env, shadowOptions, params);

    // the sticker is the effect chain input image, supplied by EffectImageChain on apply
    auto iridescence = EffectImageFilter::StickerLaserShader(params);
    if (iridescence != nullptr) {
        aniFilter->AddNextFilter(iridescence, FILTER_TYPE_IRIDESCENCE);
    }

    return AniEffectKitUtils::CreateAniObject(
        env, ANI_CLASS_FILTER.c_str(), nullptr, reinterpret_cast<ani_long>(aniFilter));
}

ani_object AniFilter::GetPixelMap(ani_env* env, ani_object obj)
{
    AniFilter* thisFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    bool forceCpu = false;
    if (!thisFilter) {
        EFFECT_LOG_E("thisFilter is null");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (thisFilter->Render(forceCpu) != DrawingError::ERR_OK) {
        EFFECT_LOG_E("Render error");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    return Media::PixelMapTaiheAni::CreateEtsPixelMap(env, thisFilter->GetDstPixelMap());
}

ani_object AniFilter::SetGpuResourceTag(ani_env* env, ani_object obj, ani_int tagId, ani_string tagName)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }

    static constexpr size_t MAX_CUSTOM_TAG_NAME_LEN = 64;
    std::string name;
    if (tagName != nullptr) {
        ani_size len = 0;
        if (env->String_GetUTF8Size(tagName, &len) == ANI_OK && len > 0) {
            // String_GetUTF8 rejects undersized buffers (ANI_BUFFER_TO_SMALL), so cap the fetch
            // at the parse limit with a byte-range substring fetch; overlong tails are not copied.
            const ani_size fetchLen = std::min<ani_size>(len, MAX_CUSTOM_TAG_NAME_LEN);
            std::vector<char> buf(fetchLen + 1);
            ani_size realLen = 0;
            if (env->String_GetUTF8SubString(tagName, 0, fetchLen, buf.data(), fetchLen + 1, &realLen) == ANI_OK) {
                buf[realLen] = '\0';
                name = std::string(buf.data(), realLen);
            } else {
                EFFECT_LOG_E("SetGpuResourceTag String_GetUTF8SubString failed");
            }
        }
    }
    {
        std::lock_guard<std::mutex> lock(aniFilter->tagStatsMutex_);
        aniFilter->customTagId_ = static_cast<uint32_t>(tagId);
        aniFilter->customTagName_ = name.substr(0, MAX_CUSTOM_TAG_NAME_LEN);
    }
    return obj;
}

ani_string AniFilter::GetGpuMemoryStatistics(ani_env* env, ani_object obj)
{
    AniFilter* aniFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("GetFilterFromEnv failed");
        return ani_string{};
    }

    // Snapshot the statistics under the lock so a concurrent Render publish is not raced
    std::string statistics;
    {
        std::lock_guard<std::mutex> lock(aniFilter->tagStatsMutex_);
        statistics = aniFilter->gpuMemoryStatistics_;
    }
    ani_string result{};
    if (env->String_NewUTF8(statistics.c_str(), statistics.size(), &result) != ANI_OK) {
        EFFECT_LOG_E("GetGpuMemoryStatistics String_NewUTF8 failed");
        return ani_string{};
    }
    return result;
}

ani_object AniFilter::CreateEffectFromPtr(ani_env* env, std::shared_ptr<Media::PixelMap> pixelMap)
{
    if (!pixelMap) {
        EFFECT_LOG_E("AniFilter::CreateEffectFromPtr pixelMap is null");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    auto aniFilter = std::make_unique<AniFilter>();
    aniFilter->srcPixelMap_ = pixelMap;
    static const char* className = ANI_CLASS_FILTER.c_str();
    const char* methodSig = "l:";
    ani_object result = AniEffectKitUtils::CreateAniObject(
        env, className, methodSig, reinterpret_cast<ani_long>(aniFilter.get()));
    ani_boolean resultIsUndefined = ANI_TRUE;
    if (env->Reference_IsUndefined(result, &resultIsUndefined) == ANI_OK && !resultIsUndefined) {
        (void)aniFilter.release();
    }
    return result;
}

ani_object AniFilter::KitTransferStaticEffect(ani_env* env, ani_class cls, ani_object obj)
{
    void *unwrapResult = nullptr;
    if (!arkts_esvalue_unwrap(env, obj, &unwrapResult, &FilterNapi::NAPI_TYPE_TAG)) {
        EFFECT_LOG_E("AniFilter::KitTransferStaticEffect fail to unwrap input");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (unwrapResult == nullptr) {
        EFFECT_LOG_E("AniFilter::KitTransferStaticEffect unwrapResult is nullptr");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    FilterNapi* napiFilter = static_cast<FilterNapi*>(unwrapResult);
    return static_cast<ani_object>(CreateEffectFromPtr(env, napiFilter->GetSrcPixelMap()));
}

ani_object AniFilter::kitTransferDynamicEffect(ani_env* env,  ani_class cls, ani_long obj)
{
    AniFilter* aniFilter = reinterpret_cast<AniFilter*>(obj);
    if (aniFilter == nullptr) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect aniFilter is nullptr");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    napi_env napiEnv = {};
    if (!arkts_napi_scope_open(env, &napiEnv)) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect napi scope open failed");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    napi_value napiFilter = FilterNapi::CreateEffectFromPtr(napiEnv, aniFilter->GetSrcPixelMap());
    hybridgref ref {};
    if (!hybridgref_create_from_napi(napiEnv, napiFilter, &ref)) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect create hybridgref failed");
        arkts_napi_scope_close_n(napiEnv, 0, nullptr, nullptr);
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    ani_object result {};
    if (!hybridgref_get_esvalue(env, ref, &result)) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect get esvalue failed");
        hybridgref_delete_from_napi(napiEnv, ref);
        arkts_napi_scope_close_n(napiEnv, 0, nullptr, nullptr);
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (!hybridgref_delete_from_napi(napiEnv, ref)) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect delete hybridgref fail");
        arkts_napi_scope_close_n(napiEnv, 0, nullptr, nullptr);
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    if (!arkts_napi_scope_close_n(napiEnv, 0, nullptr, nullptr)) {
        EFFECT_LOG_E("AniFilter::kitTransferDynamicEffect napi close scope fail");
        return AniEffectKitUtils::CreateAniUndefined(env);
    }
    return result;
}

void AniFilter::ReleaseGpuContext(ani_env* env, ani_object obj)
{
    AniFilter* thisFilter = AniEffectKitUtils::GetFilterFromEnv(env, obj);
    if (thisFilter == nullptr) {
        EFFECT_LOG_E("AniFilter ReleaseGpuContext GetFilterFromEnv fail");
        return;
    }
    int32_t errorCode = EFFECT_SUCCESS;
    EffectImageChain::ReleaseGpuContext(&errorCode);
    if (errorCode != EFFECT_SUCCESS) {
        EFFECT_LOG_E("AniFilter ReleaseGpuContext fail, errorCode: %{public}d", errorCode);
    }
}

ani_status AniFilter::Init(ani_env* env)
{
    static const char* className = ANI_CLASS_FILTER.c_str();
    ani_class cls;
    if (env->FindClass(className, &cls) != ANI_OK) {
        EFFECT_LOG_E("Not found @ohos.effectKit.effectKit.FilterInternal");
        return ANI_NOT_FOUND;
    }

    std::array methods = {
        ani_native_function { "blurNative", "d:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(static_cast<ani_object(*)(ani_env*, ani_object, ani_double)>
            (&OHOS::Rosen::AniFilter::Blur)) },
        ani_native_function { "grayscaleNative", ":C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::Grayscale) },
        ani_native_function { "getEffectPixelMapNative", "z:C{@ohos.multimedia.image.image.PixelMap}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::GetEffectPixelMap) },
        ani_native_function{"blurNative",
            "dC{@ohos.effectKit.effectKit.TileMode}:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void *>(static_cast<ani_object (*)(ani_env *, ani_object, ani_double, ani_enum_item)>(
                &OHOS::Rosen::AniFilter::Blur))},
        ani_native_function { "brightnessNative", "d:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::Brightness) },
        ani_native_function { "invertNative", ":C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::Invert) },
        ani_native_function { "setColorMatrixNative", nullptr,
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::SetColorMatrix) },
        ani_native_function { "outlineNative",
            "dC{std.core.Object}:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(static_cast<ani_object(*)(ani_env*, ani_object, ani_double, ani_object)>
            (&OHOS::Rosen::AniFilter::Outline)) },
        ani_native_function { "halftoneNative",
            "C{std.core.Object}"
            "dC{std.core.Object}:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(static_cast<ani_object(*)(ani_env*, ani_object, ani_object, ani_double,
            ani_object)>(&OHOS::Rosen::AniFilter::Halftone)) },
        ani_native_function { "embossNative",
            "dC{@ohos.effectKit.effectKit.EmbossParam}:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::Emboss) },
        ani_native_function { "iridescenceNative",
            "C{@ohos.effectKit.effectKit.IridescenceParam}dC{std.core.Object}"
            ":C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(static_cast<ani_object(*)(ani_env*, ani_object, ani_object, ani_double,
                ani_object)>(&OHOS::Rosen::AniFilter::Iridescence)) },
        ani_native_function { "getPixelMapNative", ":C{@ohos.multimedia.image.image.PixelMap}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::GetPixelMap) },
        ani_native_function { "setGpuResourceTagNative",
            "iC{std.core.String}:C{@ohos.effectKit.effectKit.Filter}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::SetGpuResourceTag) },
        ani_native_function { "getGpuMemoryStatisticsNative", ":C{std.core.String}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::GetGpuMemoryStatistics) },
        ani_native_function { "releaseGpuContextNative", nullptr,
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::ReleaseGpuContext) },
    };
    ani_status ret = env->Class_BindNativeMethods(cls, methods.data(), methods.size());
    if (ret != ANI_OK) {
        EFFECT_LOG_E("AniFilter::Init Class_BindNativeMethods ret : %{public}d", ret);
        return ANI_ERROR;
    }
    std::array static_methods = {
        ani_native_function { "kitTransferStaticNative", "C{std.interop.ESValue}:C{std.core.Object}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::KitTransferStaticEffect) },
        ani_native_function { "kitTransferDynamicNative", "l:C{std.interop.ESValue}",
            reinterpret_cast<void*>(OHOS::Rosen::AniFilter::kitTransferDynamicEffect) }
    };
    ret = env->Class_BindStaticNativeMethods(cls, static_methods.data(), static_methods.size());
    if (ret != ANI_OK) {
        EFFECT_LOG_E("AniFilter::Init Class_BindStaticNativeMethods ret : %{public}d", ret);
        return ANI_ERROR;
    }
    return ANI_OK;
}
} // namespace Rosen
} // namespace OHOS
