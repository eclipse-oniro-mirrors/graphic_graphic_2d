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

#include "feature/distortion_correction/rs_distortion_correction.h"

#include <dlfcn.h>

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>

#include "platform/common/rs_log.h"
#include "rs_trace.h"
#include "draw/brush.h"
#include "draw/color.h"
#include "draw/surface.h"
#include "effect/runtime_effect.h"
#include "effect/runtime_shader_builder.h"
#include "effect/shader_effect.h"
#include "image/bitmap.h"
#include "image/image.h"
#include "utils/matrix.h"
#include "utils/point.h"
#include "utils/rect.h"
#include "utils/sampling_options.h"
#include "utils/vertices.h"

namespace OHOS::Rosen {
namespace {
constexpr const char* DISTORTION_PLUGIN_PATH = "/system/lib64/libiao_rs_plugin.so";
constexpr const char* TRUSTED_PLUGIN_PREFIX_SYSTEM = "/system/";
constexpr size_t MIN_PARAM_STREAM_SIZE = 1;
// Must match MAX_POST_PROCESSING_SHADER_SIZE in rs_screen_manager.cpp
constexpr size_t MAX_PARAM_STREAM_SIZE = 8 * 1024;
// Bounds for external sksl/uniform/child input
constexpr size_t MAX_SKSL_LENGTH = 8 * 64 * 1024;
constexpr uint32_t MAX_UNIFORM_COUNT = 64;
constexpr uint32_t MAX_CHILD_COUNT = 8;
// Upper bound for a single createImage pixel payload; guards against OOM.
constexpr size_t MAX_IMAGE_PIXEL_BYTES = 64 * 1024 * 1024;
// drawVertices mesh bounds; uint16 indices cap vertices at 1<<16, and both stay below INT32_MAX
// for the uint32->int narrowing into MakeCopy.
constexpr uint32_t MAX_VERTEX_COUNT = 1U << 16;
constexpr uint32_t MAX_INDEX_COUNT = 1U << 20;
static_assert(MAX_VERTEX_COUNT <= static_cast<uint32_t>(INT32_MAX));
static_assert(MAX_INDEX_COUNT <= static_cast<uint32_t>(INT32_MAX));
constexpr size_t SHADER_CACHE_MAX_SIZE = 8;
// Covers the boot window where the plugin .so may not be ready yet, without retrying forever
constexpr size_t MAX_LOAD_ATTEMPTS = 4;

const char* PLUGIN_SYMBOL_ON_LOAD = "PluginOnLoad";
const char* PLUGIN_SYMBOL_RENDER_PARAM_UPDATE = "PluginRenderParamUpdate";
const char* PLUGIN_SYMBOL_DISTORTION_PROC = "PluginDistortionProc";
const char* PLUGIN_SYMBOL_DISTORTION_QUERY = "PluginDistortionQuery";

// Map the plugin-agnostic colorType enumeration to the underlying drawing color type
Drawing::ColorType ToDrawingColorType(uint32_t colorType) noexcept
{
    switch (static_cast<RS_PluginColorType>(colorType)) {
        case RS_PluginColorType::ALPHA_8:
            return Drawing::COLORTYPE_ALPHA_8;
        case RS_PluginColorType::RGB_565:
            return Drawing::COLORTYPE_RGB_565;
        case RS_PluginColorType::ARGB_4444:
            return Drawing::COLORTYPE_ARGB_4444;
        case RS_PluginColorType::RGBA_8888:
            return Drawing::COLORTYPE_RGBA_8888;
        case RS_PluginColorType::BGRA_8888:
            return Drawing::COLORTYPE_BGRA_8888;
        case RS_PluginColorType::RGBA_F16:
            return Drawing::COLORTYPE_RGBA_F16;
        case RS_PluginColorType::N32:
            return Drawing::COLORTYPE_N32;
        case RS_PluginColorType::RGBA_1010102:
            return Drawing::COLORTYPE_RGBA_1010102;
        case RS_PluginColorType::GRAY_8:
            return Drawing::COLORTYPE_GRAY_8;
        case RS_PluginColorType::RGB_888X:
            return Drawing::COLORTYPE_RGB_888X;
        case RS_PluginColorType::RGBA_1010108:
            return Drawing::COLORTYPE_RGBA_1010108;
        case RS_PluginColorType::UNKNOWN:
        default:
            return Drawing::COLORTYPE_UNKNOWN;
    }
}

// Map the plugin-agnostic tileMode enumeration to the underlying drawing tile mode
Drawing::TileMode ToDrawingTileMode(uint32_t tileMode) noexcept
{
    switch (static_cast<RS_PluginTileMode>(tileMode)) {
        case RS_PluginTileMode::REPEAT:
            return Drawing::TileMode::REPEAT;
        case RS_PluginTileMode::MIRROR:
            return Drawing::TileMode::MIRROR;
        case RS_PluginTileMode::DECAL:
            return Drawing::TileMode::DECAL;
        case RS_PluginTileMode::CLAMP:
        default:
            return Drawing::TileMode::CLAMP;
    }
}

// Select a valid alpha type for every supported color type: opaque for alpha-less formats,
// premultiplied for formats carrying alpha (the plugin's raw-pixel contract is premultiplied).
Drawing::AlphaType ToDrawingAlphaType(Drawing::ColorType colorType) noexcept
{
    switch (colorType) {
        case Drawing::COLORTYPE_RGB_565:
        case Drawing::COLORTYPE_RGB_888X:
        case Drawing::COLORTYPE_GRAY_8:
            return Drawing::ALPHATYPE_OPAQUE;
        case Drawing::COLORTYPE_ALPHA_8:
        case Drawing::COLORTYPE_ARGB_4444:
        case Drawing::COLORTYPE_RGBA_8888:
        case Drawing::COLORTYPE_BGRA_8888:
        case Drawing::COLORTYPE_RGBA_F16:
        case Drawing::COLORTYPE_N32:
        case Drawing::COLORTYPE_RGBA_1010102:
        case Drawing::COLORTYPE_RGBA_1010108:
            return Drawing::ALPHATYPE_PREMUL;
        default:
            return Drawing::ALPHATYPE_UNKNOWN;
    }
}

// Bytes per pixel for every color type exposed by the plugin contract. Using sizeof avoids
// magic numbers and keeps the mapping aligned with the underlying channel widths.
size_t ToBytesPerPixel(Drawing::ColorType colorType) noexcept
{
    switch (colorType) {
        case Drawing::COLORTYPE_ALPHA_8:
        case Drawing::COLORTYPE_GRAY_8:
            return sizeof(uint8_t);
        case Drawing::COLORTYPE_RGB_565:
        case Drawing::COLORTYPE_ARGB_4444:
            return sizeof(uint16_t);
        case Drawing::COLORTYPE_RGBA_8888:
        case Drawing::COLORTYPE_BGRA_8888:
        case Drawing::COLORTYPE_RGB_888X:
        case Drawing::COLORTYPE_N32:
        case Drawing::COLORTYPE_RGBA_1010102:
            return sizeof(uint32_t);
        case Drawing::COLORTYPE_RGBA_F16:
            return sizeof(uint64_t);
        default:
            return 0U;
    }
}

} // namespace

RSDistortionCorrectionManager& RSDistortionCorrectionManager::Instance()
{
    static RSDistortionCorrectionManager instance;
    return instance;
}

void RSDistortionCorrectionManager::StoreEnabledSnapshot(ScreenId screenId, bool enabled)
{
    std::lock_guard<std::mutex> lock(snapshotMutex_);
    enabledSnapshots_[screenId] = enabled;
}

bool RSDistortionCorrectionManager::LoadEnabledSnapshot(ScreenId screenId) const
{
    // snapshotMutex_ is held only for a map op, so blocking is safe; try_lock would fall back to
    // false and flicker during a param-update race.
    std::lock_guard<std::mutex> lock(snapshotMutex_);
    auto it = enabledSnapshots_.find(screenId);
    return it != enabledSnapshots_.end() && it->second;
}

void RSDistortionCorrectionManager::HostLog(const char* tag, const char* msg)
{
    // Plugin-side diagnostics can be verbose, keep them on the debug channel
    RS_LOGD("%{public}s: %{public}s", tag, msg);
}

Drawing::Canvas& RSDistortionCorrectionManager::HostCanvasFor(void* ctx)
{
    auto& manager = Instance();
    if (manager.passCanvas_ != nullptr) {
        return *manager.passCanvas_;
    }
    return *static_cast<RSPaintFilterCanvas*>(ctx);
}

void* RSDistortionCorrectionManager::HostSnapshot(void* ctx)
{
    auto& canvas = *static_cast<RSPaintFilterCanvas*>(ctx);
    auto surface = canvas.GetSurface();
    if (surface == nullptr) {
        return nullptr;
    }
    auto image = surface->GetImageSnapshot();
    if (image == nullptr) {
        return nullptr;
    }
    // Keep every snapshot alive until the proc call ends: a second snapshot must not free the first
    auto& snapshots = Instance().snapshots_;
    snapshots.push_back(image);
    return image.get();
}

void RSDistortionCorrectionManager::HostClear(void* ctx, uint32_t rgba)
{
    HostCanvasFor(ctx).Clear(rgba);
}

void RSDistortionCorrectionManager::HostSetMatrix(void* ctx, const float matrix[RS_PLUGIN_MATRIX_SIZE])
{
    Drawing::Matrix drawingMatrix;
    drawingMatrix.SetMatrix(matrix[0], matrix[1], matrix[2], matrix[3], matrix[4], matrix[5], matrix[6], matrix[7],
        matrix[8]);
    HostCanvasFor(ctx).SetMatrix(drawingMatrix);
}

void RSDistortionCorrectionManager::HostDrawImage(void* ctx, void* image, float x, float y)
{
    if (!IsKnownImage(image)) {
        RS_LOGW("HostDrawImage failed: unknown image handle, dropped");
        return;
    }
    auto& canvas = HostCanvasFor(ctx);
    Drawing::Brush brush;
    canvas.AttachBrush(brush);
    canvas.DrawImage(*static_cast<Drawing::Image*>(image), x, y,
        Drawing::SamplingOptions(Drawing::FilterMode::LINEAR));
    canvas.DetachBrush();
}

void* RSDistortionCorrectionManager::HostCreateTarget(void* ctx, uint32_t width, uint32_t height)
{
    // Reject oversized offscreens requested by the plugin
    constexpr uint32_t MAX_TARGET_DIMENSION = static_cast<uint32_t>(INT32_MAX);
    auto* canvas = static_cast<RSPaintFilterCanvas*>(ctx);
    if (canvas == nullptr || width == 0 || height == 0) {
        return nullptr;
    }
    auto surface = canvas->GetSurface();
    if (surface == nullptr || width > MAX_TARGET_DIMENSION || height > MAX_TARGET_DIMENSION) {
        return nullptr;
    }
    auto offscreen = surface->MakeSurface(static_cast<int>(width), static_cast<int>(height));
    if (offscreen == nullptr) {
        return nullptr;
    }
    auto target = std::make_unique<PassTarget>();
    target->surface = offscreen;
    void* handle = target.get();
    Instance().targets_[handle] = std::move(target);
    return handle;
}

void* RSDistortionCorrectionManager::HostBeginPass(void* ctx, void* target)
{
    auto& manager = Instance();
    auto it = manager.targets_.find(target);
    if (it == manager.targets_.end()) {
        return nullptr;
    }
    auto surfaceCanvas = it->second->surface->GetCanvas();
    if (surfaceCanvas == nullptr) {
        return nullptr;
    }
    surfaceCanvas->ResetMatrix();
    manager.passCanvas_ = surfaceCanvas.get();
    return target;
}

void* RSDistortionCorrectionManager::HostEndPass(void* ctx, void* target)
{
    auto& manager = Instance();
    auto it = manager.targets_.find(target);
    if (it == manager.targets_.end()) {
        return nullptr;
    }
    it->second->image = it->second->surface->GetImageSnapshot();
    manager.passCanvas_ = nullptr;
    return it->second->image ? it->second->image.get() : nullptr;
}

std::shared_ptr<Drawing::RuntimeEffect> RSDistortionCorrectionManager::FindOrCreateEffect(const std::string& sksl)
{
    auto it = effectCache_.find(sksl);
    if (it != effectCache_.end()) {
        effectCacheOrder_.erase(std::remove(effectCacheOrder_.begin(), effectCacheOrder_.end(), sksl),
            effectCacheOrder_.end());
        effectCacheOrder_.push_back(sksl);
        return it->second;
    }
    auto effect = Drawing::RuntimeEffect::CreateForShader(sksl);
    if (effect == nullptr) {
        return nullptr;
    }
    CacheEffect(sksl, effect);
    return effect;
}

void RSDistortionCorrectionManager::CacheEffect(const std::string& sksl,
    std::shared_ptr<Drawing::RuntimeEffect> effect)
{
    if (effectCache_.size() >= SHADER_CACHE_MAX_SIZE && !effectCacheOrder_.empty()) {
        effectCache_.erase(effectCacheOrder_.front());
        effectCacheOrder_.erase(effectCacheOrder_.begin());
    }
    effectCache_[sksl] = effect;
    effectCacheOrder_.push_back(sksl);
}

void* RSDistortionCorrectionManager::HostCreateImageShader(void* ctx, void* image, uint32_t tileModeX,
    uint32_t tileModeY, const float matrix[RS_PLUGIN_MATRIX_SIZE])
{
    auto* imagePtr = static_cast<Drawing::Image*>(image);
    if (imagePtr == nullptr || matrix == nullptr) {
        return nullptr;
    }
    if (!IsKnownImage(image)) {
        RS_LOGW("HostCreateImageShader failed: unknown image handle, dropped");
        return nullptr;
    }
    Drawing::Matrix localMatrix;
    localMatrix.SetMatrix(matrix[0U], matrix[1U], matrix[2U], matrix[3U], matrix[4U], matrix[5U],
        matrix[6U], matrix[7U], matrix[8U]);
    auto shaderEffect = Drawing::ShaderEffect::CreateImageShader(*imagePtr, ToDrawingTileMode(tileModeX),
        ToDrawingTileMode(tileModeY), Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), localMatrix);
    if (shaderEffect == nullptr) {
        RS_LOGE("HostCreateImageShader failed: create image shader failed");
        return nullptr;
    }
    auto handle = std::make_unique<ShaderHandle>();
    handle->shaderEffect = shaderEffect;
    void* key = handle.get();
    Instance().shaders_[key] = std::move(handle);
    return key;
}

void* RSDistortionCorrectionManager::HostCreateRuntimeShader(void* ctx, const char* sksl, const float* uniforms,
    uint32_t uniformCount, void* const* childShaders, const char* const* childNames, uint32_t childCount)
{
    if (sksl == nullptr) {
        return nullptr;
    }
    // Reject oversized shaders before compiling or caching
    if (strnlen(sksl, MAX_SKSL_LENGTH + 1) > MAX_SKSL_LENGTH || uniformCount > MAX_UNIFORM_COUNT ||
        childCount > MAX_CHILD_COUNT) {
        RS_LOGW("HostCreateRuntimeShader failed: sksl/uniform/child count out of range");
        return nullptr;
    }
    auto effect = Instance().FindOrCreateEffect(std::string(sksl));
    if (effect == nullptr) {
        return nullptr;
    }
    Drawing::RuntimeShaderBuilder builder(effect);
    // uniforms[i] binds "u<i>"; a null array with nonzero count is logged and tolerated (left unbound).
    if (uniformCount > 0U && uniforms == nullptr) {
        RS_LOGW("HostCreateRuntimeShader: uniformCount>0 but uniforms is null, uniforms left unbound");
    }
    for (uint32_t i = 0U; i < uniformCount; ++i) {
        if (uniforms != nullptr) {
            const std::string uniformName = "u" + std::to_string(i);
            builder.SetUniform(uniformName.c_str(), uniforms[i]);
        }
    }
    for (uint32_t i = 0U; i < childCount; ++i) {
        if ((childShaders == nullptr) || (childNames == nullptr) || (childShaders[i] == nullptr) ||
            (childNames[i] == nullptr) || !IsKnownShader(childShaders[i])) {
            RS_LOGW("HostCreateRuntimeShader: child %{public}u invalid, dropped", i);
            continue;
        }
        auto* childHandle = static_cast<ShaderHandle*>(childShaders[i]);
        if (childHandle != nullptr && childHandle->shaderEffect != nullptr) {
            builder.SetChild(childNames[i], childHandle->shaderEffect);
        }
    }
    auto shaderEffect = builder.MakeShader(nullptr, false);
    if (shaderEffect == nullptr) {
        RS_LOGE("HostCreateRuntimeShader failed: make shader failed");
        return nullptr;
    }
    auto handle = std::make_unique<ShaderHandle>();
    handle->effect = effect;
    handle->shaderEffect = shaderEffect;
    void* key = handle.get();
    Instance().shaders_[key] = std::move(handle);
    return key;
}

void RSDistortionCorrectionManager::HostDrawShader(void* ctx, void* shader, uint32_t dstWidth, uint32_t dstHeight)
{
    if (!IsKnownShader(shader)) {
        RS_LOGW("HostDrawShader failed: unknown shader handle, dropped");
        return;
    }
    auto* shaderPtr = static_cast<ShaderHandle*>(shader);
    if ((shaderPtr->shaderEffect == nullptr) || (dstWidth == 0U) || (dstHeight == 0U)) {
        return;
    }
    auto& canvas = HostCanvasFor(ctx);
    Drawing::Brush brush;
    brush.SetShaderEffect(shaderPtr->shaderEffect);
    canvas.Save();
    canvas.AttachBrush(brush);
    canvas.DrawRect(Drawing::Rect(0.0f, 0.0f, static_cast<float>(dstWidth), static_cast<float>(dstHeight)));
    canvas.DetachBrush();
    canvas.Restore();
}

void* RSDistortionCorrectionManager::HostCreateImage(void* ctx, uint32_t width, uint32_t height,
    const void* pixels, size_t rowBytes, uint32_t colorType)
{
    // Reject dimensions that cannot be represented as int32_t before narrowing the conversion
    constexpr uint32_t MAX_IMAGE_DIMENSION = static_cast<uint32_t>(INT32_MAX);
    if ((width == 0U) || (height == 0U) || (width > MAX_IMAGE_DIMENSION) || (height > MAX_IMAGE_DIMENSION) ||
        (pixels == nullptr)) {
        RS_LOGE("HostCreateImage failed: invalid or oversized image dimensions");
        return nullptr;
    }
    const Drawing::ColorType drawingColorType = ToDrawingColorType(colorType);
    if (drawingColorType == Drawing::COLORTYPE_UNKNOWN) {
        RS_LOGE("HostCreateImage failed: unsupported colorType");
        return nullptr;
    }
    const size_t bytesPerPixel = ToBytesPerPixel(drawingColorType);
    // RGBA_1010108 is packed 32-bit; bound with four bytes for the size check.
    const size_t allocBytesPerPixel = (bytesPerPixel == 0U) ? sizeof(uint32_t) : bytesPerPixel;
    // Bound the payload before Build; division-first avoids size_t overflow on the product.
    if (static_cast<size_t>(height) > MAX_IMAGE_PIXEL_BYTES / allocBytesPerPixel ||
        static_cast<size_t>(width) > MAX_IMAGE_PIXEL_BYTES / (allocBytesPerPixel * static_cast<size_t>(height))) {
        RS_LOGE("HostCreateImage failed: image exceeds max allocation");
        return nullptr;
    }
    Drawing::BitmapFormat format { drawingColorType, ToDrawingAlphaType(drawingColorType) };
    Drawing::Bitmap bitmap;
    if (!bitmap.Build(static_cast<int32_t>(width), static_cast<int32_t>(height), format)) {
        RS_LOGE("HostCreateImage failed: bitmap build failed");
        return nullptr;
    }
    auto* dst = static_cast<uint8_t*>(bitmap.GetPixels());
    if (dst == nullptr) {
        return nullptr;
    }
    const size_t dstRowBytes = static_cast<size_t>(bitmap.GetRowBytes());
    // RGBA_1010108 has no bytes-per-pixel mapping in the current Drawing API; Skia allocates a tight
    // destination row in that case, so use the destination row bytes as the packed source row.
    const size_t packedRowBytes = (bytesPerPixel == 0U) ? dstRowBytes :
        (static_cast<size_t>(width) * bytesPerPixel);
    const size_t srcRowBytes = (rowBytes == 0U) ? packedRowBytes : rowBytes;
    // Reject a stride so large that height * srcRowBytes would overflow and wrap the source pointer.
    if (srcRowBytes < packedRowBytes || srcRowBytes > std::numeric_limits<size_t>::max() / height) {
        RS_LOGE("HostCreateImage failed: rowBytes out of range");
        return nullptr;
    }
    const size_t copyBytes = std::min(dstRowBytes, packedRowBytes);
    const auto* src = static_cast<const uint8_t*>(pixels);
    for (uint32_t y = 0U; y < height; ++y) {
        std::copy_n(src + (static_cast<size_t>(y) * srcRowBytes), copyBytes,
            dst + (static_cast<size_t>(y) * dstRowBytes));
    }
    auto image = std::make_shared<Drawing::Image>();
    if (!image->BuildFromBitmap(bitmap)) {
        RS_LOGE("HostCreateImage failed: build from bitmap failed");
        return nullptr;
    }
    void* key = image.get();
    Instance().images_[key] = image;
    return key;
}

void RSDistortionCorrectionManager::HostReleaseImage(void* ctx, void* image)
{
    Instance().images_.erase(image);
}

bool RSDistortionCorrectionManager::HostDrawVertices(void* ctx, void* image, const float* positions,
    const float* texCoords, uint32_t vertexCount, const uint16_t* indices, uint32_t indexCount,
    float offsetX, float offsetY)
{
    auto* imagePtr = static_cast<Drawing::Image*>(image);
    if (!IsKnownImage(image) || (positions == nullptr) || (texCoords == nullptr) || (indices == nullptr)) {
        RS_LOGE("HostDrawVertices failed: invalid or unknown image handle, dropped");
        return false;
    }
    // Bound before allocating; posPoints/texPoints are 2*vertexCount floats and MakeCopy copies again.
    if ((vertexCount == 0U) || (vertexCount > MAX_VERTEX_COUNT) ||
        (indexCount == 0U) || (indexCount > MAX_INDEX_COUNT)) {
        RS_LOGE("HostDrawVertices failed: vertex/index count out of range");
        return false;
    }
    // Every index must reference a real vertex, otherwise MakeCopy reads positions/texCoords out of bounds.
    if (*std::max_element(indices, indices + indexCount) >= vertexCount) {
        RS_LOGE("HostDrawVertices failed: index out of range");
        return false;
    }
    std::vector<Drawing::Point> posPoints(vertexCount);
    std::vector<Drawing::Point> texPoints(vertexCount);
    for (uint32_t i = 0U; i < vertexCount; ++i) {
        posPoints[i] = Drawing::Point(positions[i * 2U], positions[i * 2U + 1U]);
        texPoints[i] = Drawing::Point(texCoords[i * 2U], texCoords[i * 2U + 1U]);
    }
    Drawing::Vertices vertices;
    if (!vertices.MakeCopy(Drawing::VertexMode::TRIANGLES_VERTEXMODE, static_cast<int>(vertexCount),
        posPoints.data(), texPoints.data(), nullptr, static_cast<int>(indexCount), indices)) {
        RS_LOGE("HostDrawVertices failed: MakeCopy failed");
        return false;
    }
    auto shader = Drawing::ShaderEffect::CreateImageShader(*imagePtr, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), Drawing::Matrix());
    if (shader == nullptr) {
        RS_LOGE("HostDrawVertices failed: create image shader failed");
        return false;
    }
    auto& canvas = HostCanvasFor(ctx);
    Drawing::Brush brush;
    brush.SetShaderEffect(shader);
    canvas.Save();
    canvas.Translate(offsetX, offsetY);
    canvas.AttachBrush(brush);
    canvas.DrawVertices(vertices, Drawing::BlendMode::SRC);
    canvas.DetachBrush();
    canvas.Restore();
    return true;
}

void RSDistortionCorrectionManager::HostReleaseShader(void* ctx, void* shader)
{
    Instance().shaders_.erase(shader);
}

void RSDistortionCorrectionManager::HostReleaseTarget(void* ctx, void* target)
{
    auto& manager = Instance();
    auto it = manager.targets_.find(target);
    if (it == manager.targets_.end()) {
        return;
    }
    // Avoid leaving passCanvas_ dangling into the freed target
    auto surfaceCanvas = it->second->surface->GetCanvas();
    if (surfaceCanvas != nullptr && surfaceCanvas.get() == manager.passCanvas_) {
        manager.passCanvas_ = nullptr;
    }
    manager.targets_.erase(it);
}

void RSDistortionCorrectionManager::CleanupHandles()
{
    passCanvas_ = nullptr;
    snapshots_.clear();
    targets_.clear();
    shaders_.clear();
}

bool RSDistortionCorrectionManager::IsKnownImage(void* image)
{
    if (image == nullptr) {
        return false;
    }
    auto& manager = Instance();
    if (manager.images_.find(image) != manager.images_.end()) {
        return true;
    }
    for (auto& snapshot : manager.snapshots_) {
        if (snapshot.get() == image) {
            return true;
        }
    }
    for (auto& target : manager.targets_) {
        if (target.second->image != nullptr && target.second->image.get() == image) {
            return true;
        }
    }
    return false;
}

bool RSDistortionCorrectionManager::IsKnownShader(void* shader)
{
    return shader != nullptr && Instance().shaders_.find(shader) != Instance().shaders_.end();
}

bool RSDistortionCorrectionManager::IsTrustedPluginPath(const std::string& path)
{
    return path.rfind(TRUSTED_PLUGIN_PREFIX_SYSTEM, 0) == 0;
}

void RSDistortionCorrectionManager::LoadPlugin()
{
    char resolved[PATH_MAX] = { 0 };
    if (realpath(DISTORTION_PLUGIN_PATH, resolved) == nullptr || !IsTrustedPluginPath(resolved)) {
        RS_LOGW("RSDistortionCorrection plugin path %{public}s untrusted or unresolved", DISTORTION_PLUGIN_PATH);
        return;
    }
    void* handle = dlopen(resolved, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char* error = dlerror();
        RS_LOGW("RSDistortionCorrection dlopen %{public}s failed: %{public}s", resolved, error ? error : "unknown");
        return;
    }
    // Build into a local first so plugin_ never holds a half-initialized function table
    PluginApi api;
    api.onLoad = reinterpret_cast<decltype(api.onLoad)>(dlsym(handle, PLUGIN_SYMBOL_ON_LOAD));
    api.renderParamUpdate =
        reinterpret_cast<decltype(api.renderParamUpdate)>(dlsym(handle, PLUGIN_SYMBOL_RENDER_PARAM_UPDATE));
    api.distortionProc = reinterpret_cast<decltype(api.distortionProc)>(dlsym(handle, PLUGIN_SYMBOL_DISTORTION_PROC));
    api.distortionQuery =
        reinterpret_cast<decltype(api.distortionQuery)>(dlsym(handle, PLUGIN_SYMBOL_DISTORTION_QUERY));
    if (api.onLoad == nullptr || api.renderParamUpdate == nullptr || api.distortionProc == nullptr ||
        api.distortionQuery == nullptr) {
        RS_LOGW("RSDistortionCorrection dlsym from %{public}s failed", DISTORTION_PLUGIN_PATH);
        dlclose(handle);
        return;
    }
    RSP_HostAPI hostApi = { RS_PLUGIN_API_VERSION, &RSDistortionCorrectionManager::HostLog };
    int32_t ret = api.onLoad(&hostApi);
    if (ret != RS_PLUGIN_SUCCESS) {
        RS_LOGW("RSDistortionCorrection plugin %{public}s onLoad failed, ret:%{public}d", DISTORTION_PLUGIN_PATH,
            ret);
        dlclose(handle);
        return;
    }
    // Resident for the process lifetime; never dlclose, plugin_ points into this mapping
    api.available = true;
    plugin_ = api;
    // Invalidate old handles after reload, serialized with the render thread's use of these containers.
    {
        std::lock_guard<std::mutex> lock(handleMutex_);
        images_.clear();
    }
    RS_LOGI("RSDistortionCorrection plugin %{public}s loaded", DISTORTION_PLUGIN_PATH);
}

RSDistortionCorrectionManager::PluginApi RSDistortionCorrectionManager::GetPluginApi()
{
    std::lock_guard<std::mutex> lock(loadMutex_);
    // First call loads; later calls reuse the result, so the render hot path never re-dlopens
    if (loadAttempts_ == 0) {
        loadAttempts_++;
        LoadPlugin();
    }
    return plugin_;
}

void RSDistortionCorrectionManager::RetryPluginLoad()
{
    // A new param stream is the natural retry point: the plugin may not have been ready at boot.
    // Stop after the budget is spent so a device without the plugin does not re-dlopen on every stream.
    std::lock_guard<std::mutex> lock(loadMutex_);
    if (!plugin_.available && loadAttempts_ < MAX_LOAD_ATTEMPTS) {
        loadAttempts_++;
        LoadPlugin();
    }
}

bool RSDistortionCorrectionManager::UpdateDistortionParam(ScreenId screenId, const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_PARAM_STREAM_SIZE || size > MAX_PARAM_STREAM_SIZE) {
        return false;
    }
    // A new param stream may arrive before the plugin was ready at boot, so allow one more load attempt
    RetryPluginLoad();
    const PluginApi api = GetPluginApi();
    if (!api.available) {
        return false;
    }
    // The plugin may be updating params while the render thread queries or draws, serialize the calls
    std::lock_guard<std::mutex> lock(pluginCallMutex_);
    const bool updated = api.renderParamUpdate(static_cast<uint64_t>(screenId), data, size) == RS_PLUGIN_SUCCESS;
    if (updated) {
        // Refresh this screen's snapshot for queries blocked by this update
        StoreEnabledSnapshot(screenId, api.distortionQuery(static_cast<uint64_t>(screenId)));
    }
    return updated;
}

bool RSDistortionCorrectionManager::IsDistortionCorrectionAvailable()
{
    return GetPluginApi().available;
}

bool RSDistortionCorrectionManager::IsDistortionCorrectionEnabled(ScreenId screenId)
{
    const PluginApi api = GetPluginApi();
    if (!api.available) {
        return false;
    }
    // try_lock: fall back to the last snapshot instead of blocking the render thread
    std::unique_lock<std::mutex> lock(pluginCallMutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        return LoadEnabledSnapshot(screenId);
    }
    const bool enabled = api.distortionQuery(static_cast<uint64_t>(screenId));
    StoreEnabledSnapshot(screenId, enabled);
    return enabled;
}

void RSDistortionCorrectionManager::ApplyDistortionCorrection(RSPaintFilterCanvas& canvas, ScreenId screenId)
{
    const PluginApi api = GetPluginApi();
    if (!api.available) {
        return;
    }
    // Never block the render thread: if a param update holds the lock, skip this frame and let the
    // next frame apply the new params
    std::unique_lock<std::mutex> lock(pluginCallMutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        RS_TRACE_NAME("RSDistortionCorrection::SkipForPluginBusy");
        return;
    }
    // Keep handle containers stable for the whole proc; LoadPlugin must not clear images_ mid-use.
    std::lock_guard<std::mutex> handleLock(handleMutex_);
    RSP_CanvasOps ops = { RS_PLUGIN_API_VERSION, &canvas, &HostSnapshot, &HostClear, &HostSetMatrix,
        &HostDrawImage, &HostCreateTarget, &HostBeginPass, &HostEndPass, &HostReleaseShader,
        &HostReleaseTarget, &HostDrawVertices, &HostCreateImage, &HostReleaseImage,
        &HostCreateImageShader, &HostCreateRuntimeShader, &HostDrawShader };
    RS_TRACE_NAME("RSDistortionCorrection::ApplyDistortionCorrection");
    Drawing::AutoCanvasRestore acr(canvas, true);
    canvas.ResetMatrix();
    int32_t ret = api.distortionProc(&ops, static_cast<uint64_t>(screenId),
        static_cast<uint32_t>(canvas.GetWidth()), static_cast<uint32_t>(canvas.GetHeight()));
    if (ret != RS_PLUGIN_SUCCESS) {
        RS_LOGE("RSDistortionCorrection distortionProc failed, screenId:%{public}llu ret:%{public}d",
            static_cast<unsigned long long>(screenId), ret);
    }
    CleanupHandles();
}
} // namespace OHOS::Rosen
