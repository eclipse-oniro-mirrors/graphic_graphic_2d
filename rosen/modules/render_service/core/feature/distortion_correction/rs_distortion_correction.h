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

#ifndef RS_DISTORTION_CORRECTION_H
#define RS_DISTORTION_CORRECTION_H

#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "iao_rs_plugin_intf.h"
#include "draw/surface.h"
#include "effect/runtime_effect.h"
#include "image/image.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "screen_manager/screen_types.h"

namespace OHOS::Rosen {
/*
 * Distortion correction: dlopen the closed-source plugin libiao_rs_plugin.so and post-process
 * the whole screen content. Exposes param update (opaque byte stream), enable query and
 * apply. Params are set via RSInterfaces::SetPostProcessingShader.
 */
class RSDistortionCorrectionManager {
public:
    static RSDistortionCorrectionManager& Instance();

    /* Update the param byte stream of a screen; the host passes it through without parsing */
    bool UpdateDistortionParam(ScreenId screenId, const uint8_t* data, size_t size);

    /* Whether the plugin is usable; cheap after the first load, lets callers short-circuit */
    bool IsDistortionCorrectionAvailable();

    /* Query whether the screen currently needs distortion correction */
    bool IsDistortionCorrectionEnabled(ScreenId screenId);

    /* Apply distortion correction to the screen content; query first, then call */
    void ApplyDistortionCorrection(RSPaintFilterCanvas& canvas, ScreenId screenId);

private:
    struct PluginApi {
        bool available = false;
        int32_t (*onLoad)(const RSP_HostAPI*) = nullptr;
        int32_t (*renderParamUpdate)(uint64_t, const uint8_t*, size_t) = nullptr;
        int32_t (*distortionProc)(const RSP_CanvasOps*, uint64_t, uint32_t, uint32_t) = nullptr;
        bool (*distortionQuery)(uint64_t) = nullptr;
    };

    struct PassTarget {
        std::shared_ptr<Drawing::Surface> surface;
        std::shared_ptr<Drawing::Image> image;
    };

    struct ShaderHandle {
        std::shared_ptr<Drawing::RuntimeEffect> effect;
        std::vector<float> uniforms;
    };

    RSDistortionCorrectionManager() = default;
    ~RSDistortionCorrectionManager() = default;
    RSDistortionCorrectionManager(const RSDistortionCorrectionManager&) = delete;
    RSDistortionCorrectionManager& operator=(const RSDistortionCorrectionManager&) = delete;

    /* Load on first use and return a snapshot of the entry points; all-null when unavailable.
       Returns a copy so callers never race with a concurrent (re)load. */
    PluginApi GetPluginApi();
    /* Clear the one-shot load flag so a later param update can retry a failed load, up to a fixed budget */
    void RetryPluginLoad();
    void LoadPlugin();

    static Drawing::Canvas& HostCanvasFor(void* ctx);
    static void HostLog(const char* tag, const char* msg);
    static void* HostSnapshot(void* ctx);
    static void HostClear(void* ctx, uint32_t rgba);
    static void HostSetMatrix(void* ctx, const float matrix[RS_PLUGIN_MATRIX_SIZE]);
    static void HostDrawImage(void* ctx, void* image, float x, float y);
    static void* HostCreateTarget(void* ctx, uint32_t width, uint32_t height);
    static void* HostBeginPass(void* ctx, void* target);
    static void* HostEndPass(void* ctx, void* target);
    static void* HostCreateShader(void* ctx, const char* sksl, const float* uniforms, uint32_t uniformCount);
    static void HostDrawImageWithShader(void* ctx, void* image, void* shader, float x, float y);
    static void HostReleaseShader(void* ctx, void* shader);
    static void HostReleaseTarget(void* ctx, void* target);

    void CleanupHandles();
    std::shared_ptr<Drawing::RuntimeEffect> FindOrCreateEffect(const std::string& sksl);
    void CacheEffect(const std::string& sksl, std::shared_ptr<Drawing::RuntimeEffect> effect);

    PluginApi plugin_;
    // Guards plugin_ and loadAttempts_. Kept separate from pluginCallMutex_ so a failed load can be
    // retried without re-entering the call lock. Every read of plugin_ goes through GetPluginApi(),
    // which copies the table while holding this mutex.
    std::mutex loadMutex_;
    // Number of dlopen attempts so far; 0 means "never tried". It serves both purposes: the render hot
    // path only loads on the first call, and RetryPluginLoad stops once the budget is spent so a device
    // that never ships the plugin does not re-dlopen on every param stream.
    size_t loadAttempts_ = 0;
    // Serializes every plugin call that touches per-screen params. renderParamUpdate/distortionQuery block,
    // distortionProc uses try_lock so the render thread skips the frame instead of stalling.
    mutable std::mutex pluginCallMutex_;
    // The plugin may hold several snapshots alive within one proc call; keep every one of them owned here
    std::vector<std::shared_ptr<Drawing::Image>> snapshots_;
    Drawing::Canvas* passCanvas_ = nullptr;
    std::unordered_map<void*, std::unique_ptr<PassTarget>> targets_;
    std::unordered_map<void*, std::unique_ptr<ShaderHandle>> shaders_;
    std::unordered_map<std::string, std::shared_ptr<Drawing::RuntimeEffect>> effectCache_;
    std::vector<std::string> effectCacheOrder_;
};
} // namespace OHOS::Rosen
#endif // RS_DISTORTION_CORRECTION_H