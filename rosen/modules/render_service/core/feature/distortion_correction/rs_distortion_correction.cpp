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
#include <cstdio>
#include <string>

#include "platform/common/rs_log.h"
#include "rs_trace.h"
#include "draw/brush.h"
#include "draw/surface.h"
#include "effect/runtime_effect.h"
#include "effect/runtime_shader_builder.h"
#include "effect/shader_effect.h"
#include "image/image.h"
#include "utils/matrix.h"
#include "utils/rect.h"
#include "utils/sampling_options.h"

namespace OHOS::Rosen {
namespace {
constexpr const char* DISTORTION_PLUGIN_PATH = "libiao_rs_plugin.so";
constexpr size_t MIN_PARAM_STREAM_SIZE = 1;
constexpr size_t SHADER_CACHE_MAX_SIZE = 8;
// Covers the boot window where the plugin .so may not be ready yet, without retrying forever
constexpr size_t MAX_LOAD_ATTEMPTS = 4;
// Enough for "u" plus a 10-digit uint32 index and the terminator
constexpr size_t UNIFORM_NAME_MAX_LEN = 16;

const char* PLUGIN_SYMBOL_ON_LOAD = "PluginOnLoad";
const char* PLUGIN_SYMBOL_RENDER_PARAM_UPDATE = "PluginRenderParamUpdate";
const char* PLUGIN_SYMBOL_DISTORTION_PROC = "PluginDistortionProc";
const char* PLUGIN_SYMBOL_DISTORTION_QUERY = "PluginDistortionQuery";

} // namespace

RSDistortionCorrectionManager& RSDistortionCorrectionManager::Instance()
{
    static RSDistortionCorrectionManager instance;
    return instance;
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
    if (image == nullptr) {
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
    auto surface = static_cast<RSPaintFilterCanvas*>(ctx)->GetSurface();
    if (surface == nullptr || width == 0 || height == 0) {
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

void* RSDistortionCorrectionManager::HostCreateShader(void* ctx, const char* sksl, const float* uniforms,
    uint32_t uniformCount)
{
    if (sksl == nullptr) {
        return nullptr;
    }
    auto effect = Instance().FindOrCreateEffect(std::string(sksl));
    if (effect == nullptr) {
        return nullptr;
    }
    auto handle = std::make_unique<ShaderHandle>();
    handle->effect = effect;
    if (uniforms != nullptr && uniformCount > 0) {
        handle->uniforms.assign(uniforms, uniforms + uniformCount);
    }
    void* key = handle.get();
    Instance().shaders_[key] = std::move(handle);
    return key;
}

void RSDistortionCorrectionManager::HostDrawImageWithShader(void* ctx, void* image, void* shader, float x, float y)
{
    auto* imagePtr = static_cast<Drawing::Image*>(image);
    auto* shaderPtr = static_cast<ShaderHandle*>(shader);
    if (imagePtr == nullptr || shaderPtr == nullptr || shaderPtr->effect == nullptr) {
        return;
    }
    Drawing::RuntimeShaderBuilder builder(shaderPtr->effect);
    // Contract: uniforms[i] binds the SKSL scalar uniform "u<i>"
    char name[UNIFORM_NAME_MAX_LEN] = { 0 };
    uint32_t index = 0;
    for (const float uniform : shaderPtr->uniforms) {
        if (std::snprintf(name, sizeof(name), "u%u", index) > 0) {
            builder.SetUniform(name, uniform);
        }
        index++;
    }
    builder.SetChild("image", Drawing::ShaderEffect::CreateImageShader(*imagePtr, Drawing::TileMode::CLAMP,
        Drawing::TileMode::CLAMP, Drawing::SamplingOptions(Drawing::FilterMode::LINEAR), Drawing::Matrix()));
    auto shaderEffect = builder.MakeShader(nullptr, false);
    if (shaderEffect == nullptr) {
        return;
    }
    auto& canvas = HostCanvasFor(ctx);
    Drawing::Brush brush;
    brush.SetShaderEffect(shaderEffect);
    canvas.Save();
    canvas.Translate(x, y);
    canvas.AttachBrush(brush);
    canvas.DrawRect(Drawing::Rect(0.0f, 0.0f, static_cast<float>(imagePtr->GetWidth()),
        static_cast<float>(imagePtr->GetHeight())));
    canvas.DetachBrush();
    canvas.Restore();
}

void RSDistortionCorrectionManager::HostReleaseShader(void* ctx, void* shader)
{
    Instance().shaders_.erase(shader);
}

void RSDistortionCorrectionManager::HostReleaseTarget(void* ctx, void* target)
{
    Instance().targets_.erase(target);
}

void RSDistortionCorrectionManager::CleanupHandles()
{
    passCanvas_ = nullptr;
    snapshots_.clear();
    targets_.clear();
    shaders_.clear();
}

void RSDistortionCorrectionManager::LoadPlugin()
{
    void* handle = dlopen(DISTORTION_PLUGIN_PATH, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char* error = dlerror();
        RS_LOGW("RSDistortionCorrection dlopen %{public}s failed: %{public}s", DISTORTION_PLUGIN_PATH,
            error ? error : "unknown");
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
    // Keep the mapping alive on success: plugin_ holds pointers into it
    api.available = true;
    plugin_ = api;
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
    if (data == nullptr || size < MIN_PARAM_STREAM_SIZE) {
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
    return api.renderParamUpdate(static_cast<uint64_t>(screenId), data, size) == RS_PLUGIN_SUCCESS;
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
    std::lock_guard<std::mutex> lock(pluginCallMutex_);
    return api.distortionQuery(static_cast<uint64_t>(screenId));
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
    RSP_CanvasOps ops = { RS_PLUGIN_API_VERSION, &canvas, &HostSnapshot, &HostClear, &HostSetMatrix,
        &HostDrawImage, &HostCreateTarget, &HostBeginPass, &HostEndPass, &HostCreateShader,
        &HostDrawImageWithShader, &HostReleaseShader, &HostReleaseTarget };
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