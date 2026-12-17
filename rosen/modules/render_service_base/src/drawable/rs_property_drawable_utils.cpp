/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "drawable/rs_property_drawable_utils.h"

#include "common/rs_obj_abs_geometry.h"
#include "common/rs_optional_trace.h"
#include "drawable/rs_effect_drawable_utils.h"
#include "effect/rs_render_property_tag.h"
#include "effect/rs_render_shape_base.h"
#include "ge_render.h"
#include "ge_shader_filter_params.h"
#include "ge_visual_effect.h"
#include "ge_visual_effect_container.h"
#include <algorithm>
#include <cmath>
#include <limits>
#include "modifier/rs_render_property.h"
#include "platform/common/rs_log.h"
#include "property/rs_color_picker_def.h"
#include "property/rs_properties_painter.h"
#include "property/rs_spatial_effect_manager.h"
#include "render/rs_color_picker.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_effect_luminance_manager.h"
#include "feature/filter_cache_manager/rs_filter_cache_manager.h"

namespace OHOS {
namespace Rosen {
namespace {
constexpr int TRACE_LEVEL_TWO = 2;
constexpr int PARAM_DOUBLE = 2;

// Truncating a float outside the int32 range (incl. NaN/inf) to int is UB; clamp into a range far
// beyond any real device coordinate first. Callers clamp to device bounds afterwards, so 0 is a safe
// neutral value for non-finite input, and the bound keeps right-left arithmetic overflow-free.
inline int32_t ClampFloatToInt(float value)
{
    constexpr float SAFE_COORD_LIMIT = 1.0e9f;
    if (!std::isfinite(value)) {
        return 0;
    }
    return static_cast<int32_t>(std::clamp(value, -SAFE_COORD_LIMIT, SAFE_COORD_LIMIT));
}
} // namespace
std::shared_ptr<Drawing::RuntimeEffect> RSPropertyDrawableUtils::binarizationShaderEffect_ = nullptr;
std::shared_ptr<Drawing::RuntimeEffect> RSPropertyDrawableUtils::dynamicDimShaderEffect_ = nullptr;
std::shared_ptr<Drawing::RuntimeEffect> RSPropertyDrawableUtils::lightUpShaderEffect_ = nullptr;

Drawing::RoundRect RSPropertyDrawableUtils::RRect2DrawingRRect(const RRect& rr)
{
    Drawing::Rect rect = Drawing::Rect(
        rr.rect_.left_, rr.rect_.top_, rr.rect_.left_ + rr.rect_.width_, rr.rect_.top_ + rr.rect_.height_);

    // set radius for all 4 corner of RRect
    constexpr uint32_t NUM_OF_CORNERS_IN_RECT = 4;
    std::vector<Drawing::Point> radii(NUM_OF_CORNERS_IN_RECT);
    for (uint32_t i = 0; i < NUM_OF_CORNERS_IN_RECT; i++) {
        radii.at(i).SetX(rr.radius_[i].x_);
        radii.at(i).SetY(rr.radius_[i].y_);
    }
    return { rect, radii };
}

RectI RSPropertyDrawableUtils::DrawingRectI2RectI(const Drawing::RectI& r)
{
    return { r.left_, r.top_, r.GetWidth(), r.GetHeight() };
}

Drawing::Rect RSPropertyDrawableUtils::Rect2DrawingRect(const RectF& r)
{
    return { r.left_, r.top_, r.left_ + r.width_, r.top_ + r.height_ };
}

Vector4f RSPropertyDrawableUtils::Rect2Vector4f(const RectF& r)
{
    return { r.left_, r.top_, r.left_ + r.width_, r.top_ + r.height_ };
}

RRect RSPropertyDrawableUtils::GetRRectForDrawingBorder(
    const RSProperties& properties, const std::shared_ptr<RSBorder>& border, const bool& isOutline)
{
    if (!border) {
        return {};
    }

    return isOutline ? RRect(properties.GetRRect().rect_.MakeOutset(border->GetWidthFour()), border->GetRadiusFour())
                     : properties.GetRRect();
}

RRect RSPropertyDrawableUtils::GetInnerRRectForDrawingBorder(
    const RSProperties& properties, const std::shared_ptr<RSBorder>& border, const bool& isOutline)
{
    if (!border) {
        return {};
    }
    return isOutline ? properties.GetRRect() : properties.GetInnerRRect();
}

Color RSPropertyDrawableUtils::GetColorForShadowSyn(Drawing::Canvas* canvas, Drawing::Path& path, const Color& color,
    const int& colorStrategy)
{
    RSColor colorPicked;
    auto shadowAlpha = color.GetAlpha();
    auto matrix = canvas->GetTotalMatrix();
    if (PickColorSyn(canvas, path, matrix, colorPicked, colorStrategy)) {
        GetDarkColor(colorPicked);
    } else {
        shadowAlpha = 0;
    }
    return Color(colorPicked.GetRed(), colorPicked.GetGreen(), colorPicked.GetBlue(), shadowAlpha);
}

std::shared_ptr<Drawing::Image> RSPropertyDrawableUtils::GetShadowRegionImage(Drawing::Canvas* canvas,
    Drawing::Path& drPath, Drawing::Matrix& matrix)
{
    if (canvas == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GetShadowRegionImage canvas is null");
        return nullptr;
    }
    Drawing::Rect clipBounds = drPath.GetBounds();
    // Path bounds can hold huge or non-finite floats; convert via the int32-safe clamp
    Drawing::RectI clipIBounds = { ClampFloatToInt(clipBounds.GetLeft()), ClampFloatToInt(clipBounds.GetTop()),
        ClampFloatToInt(clipBounds.GetRight()), ClampFloatToInt(clipBounds.GetBottom()) };
    Drawing::Surface* drSurface = canvas->GetSurface();
    if (drSurface == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GetShadowRegionImage drSurface is null");
        return nullptr;
    }
    const int deviceWidth = drSurface->Width();
    const int deviceHeight = drSurface->Height();
    Drawing::Rect regionRect = {0, 0, clipIBounds.GetWidth(), clipIBounds.GetHeight()};
    Drawing::Rect regionRectDev;
    matrix.MapRect(regionRectDev, regionRect);
    int32_t fLeft = std::clamp(ClampFloatToInt(regionRectDev.GetLeft()), 0, deviceWidth - 1);
    int32_t fTop = std::clamp(ClampFloatToInt(regionRectDev.GetTop()), 0, deviceHeight - 1);
    int32_t fRight = std::clamp(ClampFloatToInt(regionRectDev.GetRight()), 0, deviceWidth - 1);
    int32_t fBottom = std::clamp(ClampFloatToInt(regionRectDev.GetBottom()), 0, deviceHeight - 1);
    if (fLeft == fRight || fTop == fBottom) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GetShadowRegionImage Shadow Rect Invalid");
        return nullptr;
    }
    Drawing::RectI regionBounds = { fLeft, fTop, fRight, fBottom };
    std::shared_ptr<Drawing::Image> shadowRegionImage = drSurface->GetImageSnapshot(regionBounds);
    return shadowRegionImage;
}

bool RSPropertyDrawableUtils::PickColorSyn(Drawing::Canvas* canvas, Drawing::Path& drPath, Drawing::Matrix& matrix,
    RSColor& colorPicked, const int& colorStrategy)
{
    std::shared_ptr<Drawing::Image> shadowRegionImage = GetShadowRegionImage(canvas, drPath, matrix);
    if (shadowRegionImage == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::PickColorSyn GetImageSnapshot Failed");
        return false;
    }
    auto scaledImage = GpuScaleImage(canvas ? canvas->GetGPUContext() : nullptr, shadowRegionImage);
    if (scaledImage == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::PickColorSyn GpuScaleImageids null");
        return false;
    }
    std::shared_ptr<Drawing::Pixmap> dst;
    const int buffLen = scaledImage->GetWidth() * scaledImage->GetHeight();
    auto pixelPtr = std::make_unique<uint32_t[]>(buffLen);
    auto info = scaledImage->GetImageInfo();
    dst = std::make_shared<Drawing::Pixmap>(info, pixelPtr.get(), info.GetWidth() * info.GetBytesPerPixel());
    bool flag = scaledImage->ReadPixels(*dst, 0, 0);
    if (!flag) {
        ROSEN_LOGE("RSPropertyDrawableUtils::PickColorSyn ReadPixel Failed");
        return false;
    }
    uint32_t errorCode = 0;
    std::shared_ptr<RSColorPicker> colorPicker = RSColorPicker::CreateColorPicker(dst, errorCode);
    if (colorPicker == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::PickColorSyn colorPicker is null");
        return false;
    }
    if (errorCode != 0) {
        return false;
    }
    Drawing::ColorQuad color;
    if (colorStrategy == SHADOW_COLOR_STRATEGY::COLOR_STRATEGY_MAIN) {
        colorPicker->GetLargestProportionColor(color);
    } else {
        colorPicker->GetAverageColor(color);
    }
    colorPicked = RSColor(Drawing::Color::ColorQuadGetR(color), Drawing::Color::ColorQuadGetG(color),
        Drawing::Color::ColorQuadGetB(color), Drawing::Color::ColorQuadGetA(color));
    return true;
}

bool RSPropertyDrawableUtils::PickColor(std::shared_ptr<Drawing::GPUContext> context,
    std::shared_ptr<Drawing::Image> image, Drawing::ColorQuad& colorPicked)
{
    image = GpuScaleImage(context, image);
    if (image == nullptr) {
        RS_LOGE("RSPropertyDrawableUtils::PickColor GpuScaleImage failed");
        return false;
    }
    const int buffLen = image->GetWidth() * image->GetHeight();
    auto pixelPtr = std::make_unique<uint32_t[]>(buffLen);
    auto info = image->GetImageInfo();
    auto dst = std::make_shared<Drawing::Pixmap>(info, pixelPtr.get(), info.GetWidth() * info.GetBytesPerPixel());
    if (!dst) {
        RS_LOGE("RSPropertyDrawableUtils::PickColor PixelMap creation failed");
        return false;
    }
    bool flag = image->ReadPixels(*dst, 0, 0);
    if (!flag) {
        RS_LOGE("RSPropertyDrawableUtils::PickColor ReadPixel Failed");
        return false;
    }
    // Use direct average calculation to avoid quantization artifacts
    if (RSColorPicker::GetAverageColorDirect(dst, colorPicked) != 0) {
        RS_LOGE("RSPropertyDrawableUtils::PickColor GetAverageColorDirect failed");
        return false;
    }
    return true;
}

namespace {
constexpr char PASS_THROUGH_PROG[] = R"(
    uniform shader imageInput;

    half4 main(float2 xy) {
        half4 c = imageInput.eval(xy);
        return half4(c.rgb, 1.0);
    }
)";

// Validate image dimensions to prevent divide by zero and overflow
bool IsImageValid(const Drawing::Image& image)
{
    if (image.GetWidth() <= 0 || image.GetHeight() <= 0) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage invalid image dimensions");
        return false;
    }
    constexpr int maxDimension = 65535; // Prevent overflow in area calculation
    if (image.GetWidth() > maxDimension || image.GetHeight() > maxDimension) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage image dimensions too large");
        return false;
    }
    const int64_t imageArea = static_cast<int64_t>(image.GetWidth()) * image.GetHeight();
    if (imageArea > std::numeric_limits<int32_t>::max()) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage image area too large");
        return false;
    }
    return true;
}
// Color picker image scaling constants
constexpr int SMALL_IMAGE_AREA_THRESHOLD = 10000; // 100 * 100 pixels
constexpr int SMALL_SCALED_IMAGE_SIZE = 8;
constexpr int LARGE_SCALED_IMAGE_SIZE = 64;
} // namespace

std::shared_ptr<Drawing::Image> RSPropertyDrawableUtils::GpuScaleImage(
    std::shared_ptr<Drawing::GPUContext> context, std::shared_ptr<Drawing::Image> image)
{
    if (!image || !IsImageValid(*image)) {
        return nullptr;
    }

    static auto effectBuilder =
        std::make_shared<Drawing::RuntimeShaderBuilder>(Drawing::RuntimeEffect::CreateForShader(PASS_THROUGH_PROG));
    if (!effectBuilder) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage effect is null");
        return nullptr;
    }

    // Safe to calculate area without overflow after dimension check
    int targetSize = (image->GetWidth() * image->GetHeight() < SMALL_IMAGE_AREA_THRESHOLD) ? SMALL_SCALED_IMAGE_SIZE
                                                                                           : LARGE_SCALED_IMAGE_SIZE;
    auto pcInfo = Drawing::ImageInfo::MakeN32Premul(targetSize, targetSize);
    Drawing::Matrix matrix;
    matrix.SetScale(
        static_cast<float>(targetSize) / image->GetWidth(), static_cast<float>(targetSize) / image->GetHeight());

    // Create offscreen surface for GPU scale operation
    auto offscreenSurface = Drawing::Surface::MakeRenderTarget(context.get(), true, pcInfo);
    if (!offscreenSurface) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage failed to create offscreen surface");
        return nullptr;
    }
    auto canvas = offscreenSurface->GetCanvas();
    if (UNLIKELY(canvas == nullptr)) {
        ROSEN_LOGE("RSPropertyDrawableUtils::GpuScaleImage failed to get offscreen canvas");
        return nullptr;
    }
    effectBuilder->SetChild("imageInput",
        Drawing::ShaderEffect::CreateImageShader(*image, Drawing::TileMode::CLAMP, Drawing::TileMode::CLAMP,
            Drawing::SamplingOptions { Drawing::FilterMode::NEAREST, Drawing::MipmapMode::NONE }, matrix));
    auto paint = effectBuilder->MakeShader(nullptr, false);
    canvas->AttachBrush(paint);
    canvas->DrawRect(Drawing::Rect(0, 0, pcInfo.GetWidth(), pcInfo.GetHeight()));
    return offscreenSurface->GetImageSnapshot();
}

void RSPropertyDrawableUtils::GetDarkColor(RSColor& color)
{
    // convert to lab
    float minColorRange = 0;
    float maxColorRange = 255;
    float R = float(color.GetRed()) / maxColorRange;
    float G = float(color.GetGreen()) / maxColorRange;
    float B = float(color.GetBlue()) / maxColorRange;

    float X = 0.4124 * R + 0.3576 * G + 0.1805 * B;
    float Y = 0.2126 * R + 0.7152 * G + 0.0722 * B;
    float Z = 0.0193 * R + 0.1192 * G + 0.9505 * B;

    float Xn = 0.9505;
    float Yn = 1.0000;
    float Zn = 1.0889999;
    float Fx = (X / Xn) > 0.008856 ? pow((X / Xn), 1.0 / 3) : (7.787 * (X / Xn) + 16.0 / 116);
    float Fy = (Y / Yn) > 0.008856 ? pow((Y / Yn), 1.0 / 3) : (7.787 * (Y / Yn) + 16.0 / 116);
    float Fz = (Z / Zn) > 0.008856 ? pow((Z / Zn), 1.0 / 3) : (7.787 * (Z / Zn) + 16.0 / 116);
    float L = 116 * Fy - 16;
    float a = 500 * (Fx - Fy);
    float b = 200 * (Fy - Fz);

    float standardLightness = 75.0;
    if (L > standardLightness) {
        float L1 = standardLightness;
        float xw = 0.9505;
        float yw = 1.0000;
        float zw = 1.0889999;

        float fy = (L1 + 16) / 116;
        float fx = fy + (a / 500);
        float fz = fy - (b / 200);

        float X1 = xw * ((pow(fx, 3) > 0.008856) ? pow(fx, 3) : ((fx - 16.0 / 116) / 7.787));
        float Y1 = yw * ((pow(fy, 3) > 0.008856) ? pow(fy, 3) : ((fy - 16.0 / 116) / 7.787));
        float Z1 = zw * ((pow(fz, 3) > 0.008856) ? pow(fz, 3) : ((fz - 16.0 / 116) / 7.787));

        float DarkR = 3.2406 * X1 - 1.5372 * Y1 - 0.4986 * Z1;
        float DarkG = -0.9689 * X1 + 1.8758 * Y1 + 0.0415 * Z1;
        float DarkB = 0.0557 * X1 - 0.2040 * Y1 + 1.0570 * Z1;

        DarkR = std::clamp(maxColorRange * DarkR, minColorRange, maxColorRange);
        DarkG = std::clamp(maxColorRange * DarkG, minColorRange, maxColorRange);
        DarkB = std::clamp(maxColorRange * DarkB, minColorRange, maxColorRange);

        color = RSColor(DarkR, DarkG, DarkB, color.GetAlpha());
    }
}

void RSPropertyDrawableUtils::BeginOffscreen(RSPaintFilterCanvas& canvas, const RectF& bounds)
{
    RS_OPTIONAL_TRACE_NAME("RSPropertyDrawableUtils::BeginOffscreen");
    auto surface = canvas.GetSurface();
    if (!surface) {
        return;
    }
    std::shared_ptr<Drawing::Surface> offscreenSurface = nullptr;
    if (ROSEN_LNE(surface->GetHdrScale(), 1.0f) &&
        surface->GetImageInfo().GetColorType() == Drawing::ColorType::COLORTYPE_RGBA_1010102) {
        auto info = Drawing::ImageInfo(bounds.width_, bounds.height_,
            Drawing::ColorType::COLORTYPE_RGBA_F16, surface->GetImageInfo().GetAlphaType(),
            surface->GetImageInfo().GetColorSpace());
        offscreenSurface = surface->MakeSurface(info);
    } else {
        offscreenSurface = surface->MakeSurface(bounds.width_, bounds.height_);
    }
    if (!offscreenSurface) {
        return;
    }
    auto offscreenCanvas = std::make_shared<RSPaintFilterCanvas>(offscreenSurface.get());
    offscreenCanvas->CopyConfigurationToOffscreenCanvas(canvas);
    canvas.StoreCanvas();
    canvas.SaveEnv();
    canvas.ReplaceMainScreenData(offscreenSurface, offscreenCanvas);
    offscreenCanvas->Clear(Drawing::Color::COLOR_TRANSPARENT);
    canvas.SavePCanvasList();
    canvas.RemoveAll();
    canvas.AddCanvas(offscreenCanvas.get());
    canvas.SetEffectData(offscreenCanvas->GetEffectData());
    canvas.SetFilterClipBounds(offscreenCanvas->GetFilterClipBounds());
}

std::shared_ptr<Drawing::Image> RSPropertyDrawableUtils::EndOffscreen(RSPaintFilterCanvas& canvas)
{
    RS_OPTIONAL_TRACE_NAME("RSPropertyDrawableUtils::EndOffscreen");
    auto surface = canvas.GetSurface();
    std::shared_ptr<Drawing::Image> imageSnapshot = nullptr;
    if (surface) {
        imageSnapshot = surface->GetImageSnapshot();
    } else {
        ROSEN_LOGD("RSPropertyDrawableUtils::EndOffscreen surface null");
    }
    // Swap the canvas back to the main screen surface, undoing BeginOffscreen.
    canvas.RestorePCanvasList();
    canvas.SwapBackMainScreenData();
    canvas.RestoreEnv();
    return imageSnapshot;
}

void RSPropertyDrawableUtils::DrawForegroundFilter(RSPaintFilterCanvas& canvas,
    const std::shared_ptr<RSFilter>& rsFilter, std::optional<RectF> drawRect)
{
    RS_OPTIONAL_TRACE_NAME("DrawForegroundFilter restore");
    auto imageSnapshot = EndOffscreen(canvas);

    if (rsFilter == nullptr) {
        return;
    }

    if (imageSnapshot == nullptr) {
        ROSEN_LOGD("RSPropertyDrawableUtils::DrawForegroundFilter image null");
        return;
    }

    Drawing::Rect dst = drawRect.has_value() ? Rect2DrawingRect(drawRect.value()) :
        Drawing::Rect(0, 0, imageSnapshot->GetWidth(), imageSnapshot->GetHeight());

    if (rsFilter->IsDrawingFilter()) {
        auto rsDrawingFilter = std::static_pointer_cast<RSDrawingFilter>(rsFilter);
        rsDrawingFilter->SetDisableFilterCache(canvas.GetDisableFilterCache());
        rsDrawingFilter->DrawImageRect(canvas, imageSnapshot, Drawing::Rect(0, 0, imageSnapshot->GetWidth(),
            imageSnapshot->GetHeight()), dst);
        return;
    }

    auto foregroundFilter = std::static_pointer_cast<RSDrawingFilterOriginal>(rsFilter);
    if (foregroundFilter->GetFilterType() == RSFilter::MOTION_BLUR) {
        if (canvas.GetDisableFilterCache()) {
            foregroundFilter->DisableMotionBlur(true);
        } else {
            foregroundFilter->DisableMotionBlur(false);
        }
    }

    foregroundFilter->DrawImageRect(canvas, imageSnapshot, Drawing::Rect(0, 0, imageSnapshot->GetWidth(),
        imageSnapshot->GetHeight()), dst);
}

void RSPropertyDrawableUtils::DrawColorFilter(
    Drawing::Canvas* canvas, const std::shared_ptr<Drawing::ColorFilter>& colorFilter)
{
    if (canvas == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawColorFilter canvas is null");
        return;
    }
    if (colorFilter == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawColorFilter null colorFilter.");
        return;
    }

    Drawing::Brush brush;
    brush.SetAntiAlias(true);
    Drawing::Filter filter;
    filter.SetColorFilter(colorFilter);
    brush.SetFilter(filter);
    auto surface = canvas->GetSurface();
    if (surface == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawColorFilter surface is null");
        return;
    }
    auto clipBounds = canvas->GetLocalClipBounds();
    Drawing::AutoCanvasRestore acr(*canvas, false);
    Drawing::SaveLayerOps slo(&clipBounds, &brush, Drawing::SaveLayerOps::Flags::INIT_WITH_PREVIOUS);
    auto* paintFilterCanvas = static_cast<RSPaintFilterCanvas*>(canvas);
    paintFilterCanvas->SaveLayer(slo);
}

void RSPropertyDrawableUtils::DrawLightUpEffect(Drawing::Canvas* canvas, const float lightUpEffectDegree)
{
    if (!ROSEN_GE(lightUpEffectDegree, 0.0) || !ROSEN_LNE(lightUpEffectDegree, 1.0)) {
        ROSEN_LOGE(
            "RSPropertyDrawableUtils::DrawLightUpEffect Invalid lightUpEffectDegree %{public}f", lightUpEffectDegree);
        return;
    }

    Drawing::Surface* surface = canvas->GetSurface();
    if (surface == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawLightUpEffect surface is null");
        return;
    }

    auto clipBounds = canvas->GetDeviceClipBounds();
    auto image = surface->GetImageSnapshot(clipBounds, false);
    if (image == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawLightUpEffect image is null");
        return;
    }
    Drawing::Matrix scaleMat;
    auto imageShader = Drawing::ShaderEffect::CreateImageShader(*image, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), scaleMat);
    auto shader = MakeLightUpShader(lightUpEffectDegree, imageShader);
    if (shader == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::MakeLightUpShader shader is null");
        return;
    }
    Drawing::Brush brush;
    brush.SetShaderEffect(shader);
    Drawing::AutoCanvasRestore acr(*canvas, true);
    canvas->ResetMatrix();
    canvas->Translate(clipBounds.GetLeft(), clipBounds.GetTop());
    canvas->DrawBackground(brush);
}

std::shared_ptr<Drawing::ShaderEffect> RSPropertyDrawableUtils::MakeLightUpShader(
    float lightUpDeg, std::shared_ptr<Drawing::ShaderEffect> imageShader)
{
    static constexpr char prog[] = R"(
        uniform float lightUpDeg;
        uniform shader imageShader;
        vec3 rgb2hsv(in vec3 c)
        {
            vec4 K = vec4(0.0, -1.0 / 3.0, 2.0 / 3.0, -1.0);
            vec4 p = mix(vec4(c.bg, K.wz), vec4(c.gb, K.xy), step(c.b, c.g));
            vec4 q = mix(vec4(p.xyw, c.r), vec4(c.r, p.yzx), step(p.x, c.r));
            float d = q.x - min(q.w, q.y);
            float e = 1.0e-10;
            return vec3(abs(q.z + (q.w - q.y) / (6.0 * d + e)), d / (q.x + e), q.x);
        }
        vec3 hsv2rgb(in vec3 c)
        {
            vec3 rgb = clamp(abs(mod(c.x * 6.0 + vec3(0.0, 4.0, 2.0), 6.0) - 3.0) - 1.0, 0.0, 1.0);
            return c.z * mix(vec3(1.0), rgb, c.y);
        }
        half4 main(float2 coord)
        {
            vec4 color = imageShader.eval(coord);
            float a = color.a;
            vec3 rgb = max(color.rgb, 0.0);
            vec3 hsv = rgb2hsv(rgb);
            float satUpper = clamp(hsv.y * 1.2, 0.0, 1.0);
            hsv.y = mix(satUpper, hsv.y, lightUpDeg);
            hsv.z += lightUpDeg - 1.0;
            hsv.z = max(hsv.z, 0.0);
            return vec4(hsv2rgb(hsv), a);
        }
    )";
    if (lightUpShaderEffect_ == nullptr) {
        lightUpShaderEffect_ = Drawing::RuntimeEffect::CreateForShader(prog);
        if (lightUpShaderEffect_ == nullptr) {
            ROSEN_LOGE("MakeLightUpShader::RuntimeShader effect error\n");
            return nullptr;
        }
    }
    std::shared_ptr<Drawing::ShaderEffect> children[] = {imageShader};
    size_t childCount = 1;
    auto data = std::make_shared<Drawing::Data>();
    data->BuildWithCopy(&lightUpDeg, sizeof(lightUpDeg));
    return lightUpShaderEffect_->MakeShader(data, children, childCount, nullptr, false);
}

void RSPropertyDrawableUtils::DrawDynamicDim(Drawing::Canvas* canvas, const float dynamicDimDegree)
{
    if (!ROSEN_GE(dynamicDimDegree, 0.0) || !ROSEN_LNE(dynamicDimDegree, 1.0)) {
        ROSEN_LOGE(
            "RSPropertyDrawableUtils::DrawDynamicDim Invalid dynamicDimDegree %{public}f", dynamicDimDegree);
        return;
    }

    Drawing::Surface* surface = canvas->GetSurface();
    if (surface == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawDynamicDim surface is null");
        return;
    }

    auto clipBounds = canvas->GetDeviceClipBounds();
    auto image = surface->GetImageSnapshot(clipBounds, false);
    if (image == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawDynamicDim image is null");
        return;
    }

    Drawing::Matrix scaleMat;
    auto imageShader = Drawing::ShaderEffect::CreateImageShader(*image, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), scaleMat);
    auto shader = MakeDynamicDimShader(dynamicDimDegree, imageShader);
    if (shader == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawDynamicDim shader is null");
        return;
    }
    Drawing::Brush brush;
    brush.SetShaderEffect(shader);
    Drawing::AutoCanvasRestore acr(*canvas, true);
    canvas->ResetMatrix();
    canvas->Translate(clipBounds.GetLeft(), clipBounds.GetTop());
    canvas->DrawBackground(brush);
}

std::shared_ptr<Drawing::ShaderEffect> RSPropertyDrawableUtils::MakeDynamicDimShader(
    float dynamicDimDeg, std::shared_ptr<Drawing::ShaderEffect> imageShader)
{
    static constexpr char prog[] = R"(
        uniform half dynamicDimDeg;
        uniform shader imageShader;

        vec3 rgb2hsv(in vec3 c)
        {
            vec4 K = vec4(0.0, -1.0 / 3.0, 2.0 / 3.0, -1.0);
            vec4 p = mix(vec4(c.bg, K.wz), vec4(c.gb, K.xy), step(c.b, c.g));
            vec4 q = mix(vec4(p.xyw, c.r), vec4(c.r, p.yzx), step(p.x, c.r));
            float d = q.x - min(q.w, q.y);
            float e = 1.0e-10;
            return vec3(abs(q.z + (q.w - q.y) / (6.0 * d + e)), d / (q.x + e), q.x);
        }
        vec3 hsv2rgb(in vec3 c)
        {
            vec3 rgb = clamp(abs(mod(c.x * 6.0 + vec3(0.0, 4.0, 2.0), 6.0) - 3.0) - 1.0, 0.0, 1.0);
            return c.z * mix(vec3(1.0), rgb, c.y);
        }
        half4 main(float2 coord)
        {
            vec3 hsv = rgb2hsv(imageShader.eval(coord).rgb);
            float value = max(0.8, dynamicDimDeg); // 0.8 is min saturation ratio.
            hsv.y = hsv.y * (1.75 - value * 0.75); // saturation value [1.0 , 1.15].
            hsv.z = min(hsv.z * dynamicDimDeg, 1.0);
            return vec4(hsv2rgb(hsv), 1.0);
        }
    )";
    if (dynamicDimShaderEffect_ == nullptr) {
        dynamicDimShaderEffect_ = Drawing::RuntimeEffect::CreateForShader(prog);
        if (dynamicDimShaderEffect_ == nullptr) {
            ROSEN_LOGE("MakeDynamicDimShader::RuntimeShader effect error\n");
            return nullptr;
        }
    }
    std::shared_ptr<Drawing::ShaderEffect> children[] = {imageShader};
    size_t childCount = 1;
    auto data = std::make_shared<Drawing::Data>();
    data->BuildWithCopy(&dynamicDimDeg, sizeof(dynamicDimDeg));
    return dynamicDimShaderEffect_->MakeShader(data, children, childCount, nullptr, false);
}

std::shared_ptr<Drawing::ShaderEffect> RSPropertyDrawableUtils::MakeBinarizationShader(
    float low, float high, float thresholdLow, float thresholdHigh, std::shared_ptr<Drawing::ShaderEffect> imageShader)
{
    static constexpr char prog[] = R"(
        uniform mediump float ubo_low;
        uniform mediump float ubo_high;
        uniform mediump float ubo_thresholdLow;
        uniform mediump float ubo_thresholdHigh;
        uniform shader imageShader;
        mediump vec4 main(vec2 drawing_coord) {
            mediump vec3 c = imageShader(drawing_coord).rgb;
            float gray = 0.299 * c.r + 0.587 * c.g + 0.114 * c.b;
            float lowRes = mix(ubo_high, -1.0, step(ubo_thresholdLow, gray));
            float highRes = mix(-1.0, ubo_low, step(ubo_thresholdHigh, gray));
            float midRes = (ubo_thresholdHigh - gray) * (ubo_high - ubo_low) /
            (ubo_thresholdHigh - ubo_thresholdLow) + ubo_low;
            float invertedGray = mix(midRes, max(lowRes, highRes), step(-0.5, max(lowRes, highRes)));
            mediump vec3 invert = vec3(invertedGray);
            mediump vec4 res = vec4(invert, 1.0);
            return res;
        }
    )";
    if (binarizationShaderEffect_ == nullptr) {
        binarizationShaderEffect_ = Drawing::RuntimeEffect::CreateForShader(prog);
        if (binarizationShaderEffect_ == nullptr) {
            ROSEN_LOGE("RSPropertyDrawableUtils::MakeBinarizationShader effect error\n");
            return nullptr;
        }
    }
    std::shared_ptr<Drawing::RuntimeShaderBuilder> builder =
        std::make_shared<Drawing::RuntimeShaderBuilder>(binarizationShaderEffect_);
    thresholdHigh = thresholdHigh <= thresholdLow ? thresholdHigh + 1e-6 : thresholdHigh;
    builder->SetChild("imageShader", imageShader);
    builder->SetUniform("ubo_low", low);
    builder->SetUniform("ubo_high", high);
    builder->SetUniform("ubo_thresholdLow", thresholdLow);
    builder->SetUniform("ubo_thresholdHigh", thresholdHigh);
    return builder->MakeShader(nullptr, false);
}

void RSPropertyDrawableUtils::DrawBinarization(Drawing::Canvas* canvas, const std::optional<Vector4f>& aiInvert)
{
    if (!aiInvert.has_value()) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawBinarization aiInvert has no value");
        return;
    }
    auto drSurface = canvas->GetSurface();
    if (drSurface == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawBinarization drSurface is null");
        return;
    }
    auto clipBounds = canvas->GetDeviceClipBounds();
    auto imageSnapshot = drSurface->GetImageSnapshot(clipBounds);
    if (imageSnapshot == nullptr) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawBinarization image is null");
        return;
    }
    Drawing::Matrix matrix;
    auto imageShader = Drawing::ShaderEffect::CreateImageShader(*imageSnapshot, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), matrix);
    float thresholdLow = aiInvert->z_ - aiInvert->w_;
    float thresholdHigh = aiInvert->z_ + aiInvert->w_;
    auto shader = MakeBinarizationShader(aiInvert->x_, aiInvert->y_, thresholdLow, thresholdHigh, imageShader);
    Drawing::Brush brush;
    brush.SetShaderEffect(shader);
    brush.SetAntiAlias(true);
    Drawing::AutoCanvasRestore acr(*canvas, true);
    canvas->ResetMatrix();
    canvas->Translate(clipBounds.GetLeft(), clipBounds.GetTop());
    canvas->DrawBackground(brush);
}

Drawing::Path RSPropertyDrawableUtils::CreateShadowPath(const std::shared_ptr<RSPath> rsPath,
    const std::shared_ptr<RSPath>& clipBounds, const std::shared_ptr<RRect>& shapeRrect, const RRect& rrect)
{
    Drawing::Path path;
    if (rsPath && rsPath->GetDrawingPath().IsValid()) {
        path = rsPath->GetDrawingPath();
    } else if (shapeRrect != nullptr) {
        path.AddRoundRect(RRect2DrawingRRect(*shapeRrect));
    } else if (clipBounds) {
        path = clipBounds->GetDrawingPath();
    } else {
        path.AddRoundRect(RRect2DrawingRRect(rrect));
    }
    return path;
}

void RSPropertyDrawableUtils::DrawShadow(Drawing::Canvas* canvas, Drawing::Path& path, const float& offsetX,
    const float& offsetY, const float& elevation, const bool& isFilled, Color spotColor,
    const bool& useBoundsClip, const RRect& rRect_)
{
    RS_OPTIONAL_TRACE_NAME_FMT_LEVEL(TRACE_LEVEL_TWO,
        "RSPropertyDrawableUtils::DrawShadow, ShadowElevation: %f, ShadowOffsetX: "
        "%f, ShadowOffsetY: %f, bounds: %s",
        elevation, offsetX, offsetY, path.GetBounds().ToString().c_str());
    Drawing::AutoCanvasRestore acr(*canvas, true);
    if (!isFilled) {
        if (useBoundsClip) {
            canvas->ClipRoundRect(RSPropertyDrawableUtils::RRect2DrawingRRect(rRect_),
                Drawing::ClipOp::DIFFERENCE, true);
        } else {
            canvas->ClipPath(path, Drawing::ClipOp::DIFFERENCE, true);
        }
    }
    path.Offset(offsetX, offsetY);
    Drawing::Point3 planeParams = {0.0f, 0.0f, elevation};
    std::vector<Drawing::Point> pt{{path.GetBounds().GetLeft() + path.GetBounds().GetWidth() / 2,
        path.GetBounds().GetTop() + path.GetBounds().GetHeight() / 2}};
    canvas->GetTotalMatrix().MapPoints(pt, pt, 1);
    Drawing::Point3 lightPos = {pt[0].GetX(), pt[0].GetY(), DEFAULT_LIGHT_HEIGHT};
    Color ambientColor = Color::FromArgbInt(DEFAULT_AMBIENT_COLOR);
    ambientColor.MultiplyAlpha(canvas->GetAlpha());
    spotColor.MultiplyAlpha(canvas->GetAlpha());
    canvas->DrawShadowStyle(path, planeParams, lightPos, DEFAULT_LIGHT_RADIUS, Drawing::Color(ambientColor.AsArgbInt()),
        Drawing::Color(spotColor.AsArgbInt()), Drawing::ShadowFlags::TRANSPARENT_OCCLUDER, true);
}

void RSPropertyDrawableUtils::DrawShadowMaskFilter(Drawing::Canvas* canvas, Drawing::Path& path, const float& offsetX,
    const float& offsetY, const float& radius, const bool& isFilled, Color spotColor, bool disableSDFBlur,
    const bool& useBoundsClip, const RRect& rRect_)
{
    if (UNLIKELY(canvas == nullptr)) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawShadowMaskFilter canvas is null");
        return;
    }
    RS_OPTIONAL_TRACE_NAME_FMT_LEVEL(TRACE_LEVEL_TWO,
        "RSPropertyDrawableUtils::DrawShadowMaskFilter, Radius: %f, ShadowOffsetX: "
        "%f, ShadowOffsetY: %f, bounds: %s",
        radius, offsetX, offsetY, path.GetBounds().ToString().c_str());
    Drawing::AutoCanvasRestore acr(*canvas, true);
    if (!isFilled) {
        if (useBoundsClip) {
            canvas->ClipRoundRect(RSPropertyDrawableUtils::RRect2DrawingRRect(rRect_),
                Drawing::ClipOp::DIFFERENCE, true);
        } else {
            canvas->ClipPath(path, Drawing::ClipOp::DIFFERENCE, true);
        }
    }
    path.Offset(offsetX, offsetY);
    Drawing::Brush brush;
    brush.SetColor(Drawing::Color::ColorQuadSetARGB(
        spotColor.GetAlpha(), spotColor.GetRed(), spotColor.GetGreen(), spotColor.GetBlue()));
    brush.SetAntiAlias(true);
    if (ROSEN_GNE(radius, 0.f)) {
        Drawing::Filter filter;
        filter.SetMaskFilter(
            Drawing::MaskFilter::CreateBlurMaskFilter(Drawing::BlurType::NORMAL, radius, true, disableSDFBlur));
        brush.SetFilter(filter);
    }
    canvas->AttachBrush(brush);
    auto stencilVal = canvas->GetStencilVal();
    if (stencilVal > 0) {
        --stencilVal; // shadow positioned under app window
    }
    if (stencilVal > Drawing::Canvas::INVALID_STENCIL_VAL && stencilVal < canvas->GetMaxStencilVal()) {
        RS_OPTIONAL_TRACE_NAME_FMT("DrawPathWithStencil, stencilVal: %" PRId64 "", stencilVal);
        canvas->DrawPathWithStencil(path, static_cast<uint32_t>(stencilVal));
    } else {
        canvas->DrawPath(path);
    }
    canvas->DetachBrush();
}

void RSPropertyDrawableUtils::DrawUseEffect(RSPaintFilterCanvas* canvas, UseEffectType useEffectType)
{
    const auto& effectData = useEffectType == UseEffectType::EFFECT_COMPONENT ?
        canvas->GetEffectData() : canvas->GetBehindWindowData();
    if (effectData == nullptr || effectData->cachedImage_ == nullptr ||
        !RSFilterCacheManager::IsEffectMergeEnabled()) {
        return;
    }
    RS_TRACE_FUNC();
    Drawing::AutoCanvasRestore acr(*canvas, true);
    // Align the current coordinate system with the one that the effect data was generated from. In most cases,
    // the two coordinate systems are the same, so the cachedMatrix_ should be set to identity.
    canvas->SetMatrix(effectData->cachedMatrix_);
    auto visibleRect = canvas->GetVisibleRect();
    visibleRect.Round();
    auto visibleIRect = Drawing::RectI(
        static_cast<int>(visibleRect.GetLeft()), static_cast<int>(visibleRect.GetTop()),
        static_cast<int>(visibleRect.GetRight()), static_cast<int>(visibleRect.GetBottom()));
    if (!visibleIRect.IsEmpty()) {
        canvas->ClipRect(visibleIRect, Drawing::ClipOp::INTERSECT);
    }
    Drawing::Brush brush;
    canvas->AttachBrush(brush);
    // Draw the cached image in the coordinate system where the effect data is generated. The image content
    // outside the device clip bounds will be automatically clipped.
    auto cachedImageSrcRect = Drawing::Rect(0, 0, effectData->cachedImage_->GetWidth(),
        effectData->cachedImage_->GetHeight());
    canvas->DrawImageRect(*effectData->cachedImage_, cachedImageSrcRect, effectData->cachedRect_,
        Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), Drawing::SrcRectConstraint::STRICT_SRC_RECT_CONSTRAINT);
    RS_OPTIONAL_TRACE_NAME_FMT("RSPropertyDrawableUtils::DrawUseEffect cachedRect_:%s, DeviceClipBounds:%s, "
        "IdentityMatrix: %d", effectData->cachedRect_.ToString().c_str(),
        canvas->GetDeviceClipBounds().ToString().c_str(), effectData->cachedMatrix_.IsIdentity());
    canvas->DetachBrush();
}

std::shared_ptr<Drawing::Image> RSPropertyDrawableUtils::DrawDepthOcclusion(Drawing::Canvas* canvas,
    const std::shared_ptr<Drawing::Image>& snapshot, const std::shared_ptr<Drawing::Image>& depthMap,
    const Vector4f& depthPlane, const Vector2f& nearFar, float occlusionWeight, const Drawing::Matrix& invMatrix)
{
    if (!canvas || !snapshot) {
        ROSEN_LOGE("RSPropertyDrawableUtils::DrawDepthOcclusion canvas or snapshot is null");
        return nullptr;
    }

    auto imageInfo = snapshot->GetImageInfo();
    Drawing::Rect src(0, 0, imageInfo.GetWidth(), imageInfo.GetHeight());
    Drawing::Rect dst = src;

    auto geVisualEffect = std::make_shared<Drawing::GEVisualEffect>(Drawing::GE_FILTER_DEPTH_OCCLUSION,
        Drawing::DrawingPaintType::BRUSH);

    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_DEPTH_MAP, depthMap);
    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_MATRIX, invMatrix);
    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_DEPTH_PLANE, depthPlane);
    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_WEIGHT, occlusionWeight);
    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_NEAR, nearFar.x_);
    geVisualEffect->SetParam(Drawing::GE_FILTER_DEPTH_OCCLUSION_FAR, nearFar.y_);

    auto geContainer = std::make_shared<Drawing::GEVisualEffectContainer>();
    geContainer->AddToChainedFilter(geVisualEffect);

    auto geRender = std::make_shared<GraphicsEffectEngine::GERender>();
    GraphicsEffectEngine::GERender::ShaderFilterEffectContext context;
    context.image = snapshot;
    context.src = src;
    context.dst = dst;

    return geRender->ApplyImageEffect(*canvas, *geContainer, context, Drawing::SamplingOptions());
}

Color RSPropertyDrawableUtils::CalculateInvertColor(const Color& backgroundColor)
{
    uint32_t a = backgroundColor.GetAlpha();
    uint32_t r = 255 - backgroundColor.GetRed(); // 255 max red channel value
    uint32_t g = 255 - backgroundColor.GetGreen(); // 255 max green channel value
    uint32_t b = 255 - backgroundColor.GetBlue(); // 255 max blue channel value
    return Color(r, g, b, a);
}

Color RSPropertyDrawableUtils::GetInvertBackgroundColor(RSPaintFilterCanvas& canvas, bool needClipToBounds,
    const Vector4f& boundsRect, const Color& backgroundColor)
{
    Drawing::AutoCanvasRestore acr(canvas, true);
    if (!needClipToBounds) {
        RS_LOGI("RSPropertyDrawableUtils::GetInvertBackgroundColor not GetClipToBounds");
        Drawing::Rect rect = Drawing::Rect(0, 0, boundsRect.z_, boundsRect.w_);
        canvas.ClipRect(rect, Drawing::ClipOp::INTERSECT, false);
    }
    if (backgroundColor.GetAlpha() == 0xff) { // 0xff = 255, max alpha value
        RS_LOGI("RSPropertyDrawableUtils::GetInvertBackgroundColor not alpha");
        return RSPropertyDrawableUtils::CalculateInvertColor(backgroundColor);
    }
    auto surface = canvas.GetSurface();
    std::shared_ptr<Drawing::Image> imageSnapshot = surface == nullptr ?
        nullptr :
        surface->GetImageSnapshot(canvas.GetDeviceClipBounds());
    if (imageSnapshot == nullptr) {
        RS_LOGI("RSPropertyDrawableUtils::GetInvertBackgroundColor imageSnapshot null");
        return Color(0);
    }
    auto colorPicker = RSPropertiesPainter::CalcAverageColor(imageSnapshot);
    return RSPropertyDrawableUtils::CalculateInvertColor(Color(
        Drawing::Color::ColorQuadGetR(colorPicker), Drawing::Color::ColorQuadGetG(colorPicker),
        Drawing::Color::ColorQuadGetB(colorPicker), Drawing::Color::ColorQuadGetA(colorPicker)));
}

bool RSPropertyDrawableUtils::GetGravityMatrix(const Gravity& gravity, const Drawing::Rect& rect, const float& w,
    const float& h, Drawing::Matrix& mat)
{
    if (w == rect.GetWidth() && h == rect.GetHeight()) {
        return false;
    }
    mat = Drawing::Matrix();

    switch (gravity) {
        case Gravity::CENTER: {
            mat.PreTranslate((rect.GetWidth() - w) / PARAM_DOUBLE, (rect.GetHeight() - h) / PARAM_DOUBLE);
            return true;
        }
        case Gravity::TOP: {
            mat.PreTranslate((rect.GetWidth() - w) / PARAM_DOUBLE, 0);
            return true;
        }
        case Gravity::BOTTOM: {
            mat.PreTranslate((rect.GetWidth() - w) / PARAM_DOUBLE, rect.GetHeight() - h);
            return true;
        }
        case Gravity::LEFT: {
            mat.PreTranslate(0, (rect.GetHeight() - h) / PARAM_DOUBLE);
            return true;
        }
        case Gravity::RIGHT: {
            mat.PreTranslate(rect.GetWidth() - w, (rect.GetHeight() - h) / PARAM_DOUBLE);
            return true;
        }
        case Gravity::TOP_LEFT: {
            return false;
        }
        case Gravity::TOP_RIGHT: {
            mat.PreTranslate(rect.GetWidth() - w, 0);
            return true;
        }
        case Gravity::BOTTOM_LEFT: {
            mat.PreTranslate(0, rect.GetHeight() - h);
            return true;
        }
        case Gravity::BOTTOM_RIGHT: {
            mat.PreTranslate(rect.GetWidth() - w, rect.GetHeight() - h);
            return true;
        }
        case Gravity::RESIZE: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            mat.PreScale(rect.GetWidth() / w, rect.GetHeight() / h);
            return true;
        }
        case Gravity::RESIZE_ASPECT: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::min(rect.GetWidth() / w, rect.GetHeight() / h);
            if (ROSEN_EQ(scale, 0.f)) {
                return false;
            }
            mat.PreScale(scale, scale);
            mat.PreTranslate((rect.GetWidth() / scale - w) / PARAM_DOUBLE,
                (rect.GetHeight() / scale - h) / PARAM_DOUBLE);
            return true;
        }
        case Gravity::RESIZE_ASPECT_TOP_LEFT: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::min(rect.GetWidth() / w, rect.GetHeight() / h);
            mat.PreScale(scale, scale);
            return true;
        }
        case Gravity::RESIZE_ASPECT_BOTTOM_RIGHT: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::min(rect.GetWidth() / w, rect.GetHeight() / h);
            if (ROSEN_EQ(scale, 0.f)) {
                return false;
            }
            mat.PreScale(scale, scale);
            mat.PreTranslate(rect.GetWidth() / scale - w, rect.GetHeight() / scale - h);
            return true;
        }
        case Gravity::RESIZE_ASPECT_FILL: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::max(rect.GetWidth() / w, rect.GetHeight() / h);
            if (ROSEN_EQ(scale, 0.f)) {
                return false;
            }
            mat.PreScale(scale, scale);
            mat.PreTranslate((rect.GetWidth() / scale - w) / PARAM_DOUBLE,
                (rect.GetHeight() / scale - h) / PARAM_DOUBLE);
            return true;
        }
        case Gravity::RESIZE_ASPECT_FILL_TOP_LEFT: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::max(rect.GetWidth() / w, rect.GetHeight() / h);
            mat.PreScale(scale, scale);
            return true;
        }
        case Gravity::RESIZE_ASPECT_FILL_BOTTOM_RIGHT: {
            if (ROSEN_EQ(w, 0.f) || ROSEN_EQ(h, 0.f)) {
                return false;
            }
            float scale = std::max(rect.GetWidth() / w, rect.GetHeight() / h);
            if (ROSEN_EQ(scale, 0.f)) {
                return false;
            }
            mat.PreScale(scale, scale);
            mat.PreTranslate(rect.GetWidth() / scale - w, rect.GetHeight() / scale - h);
            return true;
        }
        default: {
            ROSEN_LOGE("GetGravityMatrix unknow gravity=[%{public}d]", gravity);
            return false;
        }
    }
}

Drawing::RectI RSPropertyDrawableUtils::GetRectByStrategy(
    const Drawing::Rect& rect, RoundingStrategyType roundingStrategy)
{
    switch (roundingStrategy) {
        case RoundingStrategyType::ROUND_IN:
            return Drawing::RectI(std::ceil(rect.GetLeft()), std::ceil(rect.GetTop()), std::floor(rect.GetRight()),
                std::floor(rect.GetBottom()));
        case RoundingStrategyType::ROUND_OUT:
            return Drawing::RectI(std::floor(rect.GetLeft()), std::floor(rect.GetTop()), std::ceil(rect.GetRight()),
                std::ceil(rect.GetBottom()));
        case RoundingStrategyType::ROUND_OFF:
            return Drawing::RectI(std::round(rect.GetLeft()), std::round(rect.GetTop()), std::round(rect.GetRight()),
                std::round(rect.GetBottom()));
        case RoundingStrategyType::ROUND_STATIC_CAST_INT:
            return Drawing::RectI(static_cast<int>(rect.GetLeft()), static_cast<int>(rect.GetTop()),
                static_cast<int>(rect.GetRight()), static_cast<int>(rect.GetBottom()));
        default:
            return Drawing::RectI(std::floor(rect.GetLeft()), std::floor(rect.GetTop()), std::ceil(rect.GetRight()),
                std::ceil(rect.GetBottom()));
    }
}

std::shared_ptr<RSNGRenderShapeBase> RSPropertyDrawableUtils::GetResolvedSDFShape(const RSProperties& properties)
{
    auto sdfShape = properties.GetSDFShape();
    if (!sdfShape || sdfShape->GetType() != RSNGEffectType::SDF_DISTORT_OP_SHAPE) {
        return sdfShape;
    }
    auto foregroundFilter = properties.GetForegroundFilter();
    if (!foregroundFilter || !foregroundFilter->IsDrawingFilter()) {
        return sdfShape;
    }
    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(foregroundFilter);
    auto renderFilter = drawingFilter->GetNGRenderFilter();
    if (!renderFilter || renderFilter->GetType() != RSNGEffectType::DISTORTION_COLLAPSE) {
        return sdfShape;
    }
    auto distortOpShape = std::static_pointer_cast<RSNGRenderSDFDistortOpShape>(sdfShape);
    auto innerShape = distortOpShape->Getter<SDFDistortOpShapeShapeRenderTag>()->Get();
    return innerShape ? innerShape : sdfShape;
}
} // namespace Rosen
} // namespace OHOS
