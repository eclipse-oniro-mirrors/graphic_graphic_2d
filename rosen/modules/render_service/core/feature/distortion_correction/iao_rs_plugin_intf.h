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
 * createImage colorType enumeration class: fully aligned with Drawing::ColorType (identical numbering),
 * so the host can map/convert directly. Append new types at the end.
 * Cross-module calls pass the value converted to uint32_t.
 */
enum class RS_PluginColorType : uint32_t {
    UNKNOWN = 0,
    ALPHA_8 = 1,
    RGB_565 = 2,
    ARGB_4444 = 3,
    RGBA_8888 = 4,
    BGRA_8888 = 5,
    RGBA_F16 = 6,
    N32 = 7,
    RGBA_1010102 = 8,
    GRAY_8 = 9,
    RGB_888X = 10,
    RGBA_1010108 = 11,
};

/*
 * createImageShader tileMode enumeration class: fully aligned with Drawing::TileMode (identical numbering),
 * so the host can map/convert directly. Append new modes at the end.
 * Cross-module calls pass the value converted to uint32_t.
 */
enum class RS_PluginTileMode : uint32_t {
    CLAMP = 0,
    REPEAT = 1,
    MIRROR = 2,
    DECAL = 3,
};

/*
 * Host canvas operation table (host implements the GPU primitives, plugin orchestrates the flow).
 *
 * Base canvas contract:
 * 1. The host has already reset the canvas matrix before PluginDistortionProc and restores it after;
 * 2. matrix is 3x3 row-major [a b c; d e f; g h i], matching Drawing::Matrix::SetMatrix(a..i).
 *
 * Shader graph primitive contract (createImageShader/createRuntimeShader/drawShader):
 * 1. createImageShader builds an image shader with (tileModeX,tileModeY) and a local matrix;
 *    sampling is fixed to bilinear. matrix is 3x3 row-major mapping the draw target coordinate
 *    space to the image coordinate space (expresses the source->target warp and out-of-range handling);
 * 2. createRuntimeShader builds a runtime effect from sksl; uniforms[i] binds "u<i>" in order and
 *    childShaders[i] binds to the SKSL child shader named childNames[i] (e.g. "image","weight");
 *    childCount may be greater than one;
 * 3. drawShader paints the given shader over the current target rectangle (0,0,dstWidth,dstHeight)
 *    in the target coordinate space;
 * 4. shader handles returned by createImageShader/createRuntimeShader are released via releaseShader.
 *
 * Image creation contract (createImage):
 * createImage uploads raw pixels into a cross-frame image handle; colorType is an
 * RS_PluginColorType value (the host maps it to Drawing::ColorType); rowBytes==0 means tightly packed.
 *
 * Multi-pass contract (createTarget/beginPass/endPass):
 * 1. createTarget creates an offscreen target (width x height in pixels); after beginPass all
 *    draw callbacks are redirected to it, its matrix is reset to identity, and endPass ends the
 *    pass and returns the target content image handle (null on failure);
 * 2. during a pass, clear/setMatrix/drawImage/drawShader all act on the current target.
 *
 * Handle lifetime contract: image handles returned by snapshot/endPass and resource handles
 * returned by createRuntimeShader/createImageShader/createTarget are valid only within the current PluginDistortionProc
 * call; the host releases them all after the call returns, and the plugin may release them
 * earlier via releaseShader/releaseTarget.
 * Exception: image handles created by createImage are valid across frames (intended for
 * low-frequency data such as weight maps) and must be released by the plugin via releaseImage,
 * or by the host on plugin unload.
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
    void (*releaseShader)(void* ctx, void* shader);  /* release a shader handle */
    void (*releaseTarget)(void* ctx, void* target);  /* release a pass target handle */
    /*
     * Draw an image through a vertex mesh: positions/texCoords are [vertexCount*2] float arrays
     * in image pixels; indices are triangle indices; offsetX/offsetY translate the mesh on the canvas.
     */
    bool (*drawVertices)(void* ctx, void* image, const float* positions, const float* texCoords,
        uint32_t vertexCount, const uint16_t* indices, uint32_t indexCount, float offsetX, float offsetY);
    /*
     * Create an image from raw pixels, valid across frames. colorType is an RS_PluginColorType
     * value (the host maps it to Drawing::ColorType);
     * rowBytes==0 means tightly packed. Returns an image handle or null.
     */
    void* (*createImage)(void* ctx, uint32_t width, uint32_t height, const void* pixels,
        size_t rowBytes, uint32_t colorType);
    void (*releaseImage)(void* ctx, void* image);    /* Release an image handle created by createImage. */
    /*
     * Build an image shader with per-shader tile mode and local matrix; sampling is fixed bilinear.
     * Returns a shader handle, or null on failure.
     */
    void* (*createImageShader)(void* ctx, void* image, uint32_t tileModeX, uint32_t tileModeY,
        const float matrix[RS_PLUGIN_MATRIX_SIZE]);
    /*
     * Compose a runtime shader from sksl, scalar uniforms and named child shaders.
     * Returns a shader handle, or null on failure.
     */
    void* (*createRuntimeShader)(void* ctx, const char* sksl, const float* uniforms, uint32_t uniformCount,
        void* const *childShaders, const char* const *childNames, uint32_t childCount);
    /* Paint the shader over the current target rectangle (0,0,dstWidth,dstHeight). */
    void (*drawShader)(void* ctx, void* shader, uint32_t dstWidth, uint32_t dstHeight);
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
