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

/*
 * Description: RenderService distortion correction plugin ABI contract.
 *              This file is the only ABI contract between the closed-source plugin
 *              libiao_rs_plugin.so and OpenHarmony render_service. A copy is kept in both
 *              the img_display and graphic_2d repositories; changes must be synced both ways.
 */

#ifndef IAO_RS_PLUGIN_INTF_H
#define IAO_RS_PLUGIN_INTF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RS_PLUGIN_API_VERSION 1U

#define RS_PLUGIN_SUCCESS 0
#define RS_PLUGIN_FAILURE 1
#define RS_PLUGIN_INVALID_PARAM 2

#define RS_PLUGIN_EXPORT __attribute__((visibility("default")))

/* noexcept is C++ only; the conditional definition keeps this header usable from C and C++ */
#ifdef __cplusplus
#define RS_PLUGIN_NOEXCEPT noexcept
#else
#define RS_PLUGIN_NOEXCEPT
#endif

#define RS_PLUGIN_COLOR_BLACK 0xFF000000U

#define RS_PLUGIN_MATRIX_SIZE 9U

/*
 * Host API registered to the plugin (implemented by the host, called back by the plugin).
 * Currently provides log forwarding: plugin logs are written to hilog by the host.
 */
typedef struct {
    size_t version;                                 /* set to RS_PLUGIN_API_VERSION */
    void (*log)(const char* tag, const char* msg);  /* log callback, tag and msg provided by the plugin */
} RSP_HostAPI;

/*
 * Host canvas operation table (host implements the GPU primitives, plugin orchestrates the flow).
 *
 * Base canvas contract:
 * 1. The host has already reset the canvas matrix before PluginDistortionProc and restores it after;
 * 2. matrix is 3x3 row-major [a b c; d e f; g h i], matching Drawing::Matrix::SetMatrix(a..i).
 *
 * Custom shader contract (drawImageWithShader/createShader):
 * 1. sksl is SkSL runtime effect source with entry vec4 main(vec2);
 * 2. uniforms[i] binds the SKSL scalar uniform "u<i>" in order (e.g. uniform float u0;);
 * 3. the processed image binds the child shader named "image" (e.g. shader image;),
 *    sampled inside the shader via image.eval(vec2);
 * 4. drawImageWithShader draws the shader output at (x,y) with the original image size.
 *
 * Multi-pass contract (createTarget/beginPass/endPass):
 * 1. createTarget creates an offscreen target (width x height in pixels); after beginPass all
 *    draw callbacks are redirected to it, its matrix is reset to identity, and endPass ends the
 *    pass and returns the target content image handle (null on failure);
 * 2. during a pass, clear/setMatrix/drawImage/drawImageWithShader all act on the current target.
 *
 * Handle lifetime contract: image handles returned by snapshot/endPass and resource handles
 * returned by createShader/createTarget are valid only within the current PluginDistortionProc
 * call; the host releases them all after the call returns, and the plugin may release them
 * earlier via releaseShader/releaseTarget.
 */
typedef struct {
    size_t version;                                  /* set to RS_PLUGIN_API_VERSION */
    void* ctx;                                       /* host canvas context, opaque to the plugin */
    void* (*snapshot)(void* ctx);                    /* full-screen snapshot, returns image handle or null */
    void (*clear)(void* ctx, uint32_t rgba);         /* clear the whole screen (ARGB8888) */
    void (*setMatrix)(void* ctx, const float matrix[RS_PLUGIN_MATRIX_SIZE]); /* set homography matrix */
    void (*drawImage)(void* ctx, void* image, float x, float y); /* draw image with bilinear filtering */
    void* (*createTarget)(void* ctx, uint32_t width, uint32_t height); /* create an offscreen pass target */
    void* (*beginPass)(void* ctx, void* target);     /* begin pass, redirect later draws to the target */
    void* (*endPass)(void* ctx, void* target);       /* end pass, return the target content image handle */
    void* (*createShader)(void* ctx, const char* sksl, const float* uniforms,
        uint32_t uniformCount);                      /* create a custom shader, null on failure */
    void (*drawImageWithShader)(void* ctx, void* image, void* shader, float x,
        float y);                                    /* draw an image with the custom shader */
    void (*releaseShader)(void* ctx, void* shader);  /* release a shader handle */
    void (*releaseTarget)(void* ctx, void* target);  /* release a pass target handle */
} RSP_CanvasOps;

/*
 * Plugin load initialization (called once after render_service dlopen succeeds).
 * hostApi may be null (plugin runs silently without logging); repeated calls are idempotent.
 * Returns RS_PLUGIN_SUCCESS on success; the plugin can then provide distortion correction.
 */
RS_PLUGIN_EXPORT int32_t PluginOnLoad(const RSP_HostAPI* hostApi) RS_PLUGIN_NOEXCEPT;

/*
 * Update the distortion params of a screen (a byte stream whose format is a closed-source
 * plugin asset; the host is not aware of it). data must be non-null with at least 1 byte;
 * the plugin creates the per-screen param instance only when it first receives params.
 * Returns RS_PLUGIN_SUCCESS when the params take effect; RS_PLUGIN_INVALID_PARAM when the
 * stream is rejected, in which case the plugin keeps the previous params of that screen.
 */
RS_PLUGIN_EXPORT int32_t PluginRenderParamUpdate(uint64_t screenId, const uint8_t* data,
    size_t size) RS_PLUGIN_NOEXCEPT;

/*
 * Distortion correction: the plugin orchestrates the whole-screen flow with its own algorithm
 * (e.g. snapshot -> trapezoid correction -> custom shader multi-pass).
 * ops is built on the host stack and is valid only for this call; width/height are the canvas
 * size in pixels. The host guarantees this is called only when PluginDistortionQuery is true.
 * Returns RS_PLUGIN_SUCCESS when the current frame has been processed.
 */
RS_PLUGIN_EXPORT int32_t PluginDistortionProc(const RSP_CanvasOps* ops, uint64_t screenId,
    uint32_t width, uint32_t height) RS_PLUGIN_NOEXCEPT;

/*
 * Enable query (used by the host in pre-render stages such as damage region expansion).
 * Returns false when the screen has never received params or the params are identity.
 * Returns true when the screen currently needs distortion correction.
 */
RS_PLUGIN_EXPORT bool PluginDistortionQuery(uint64_t screenId) RS_PLUGIN_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif /* IAO_RS_PLUGIN_INTF_H */