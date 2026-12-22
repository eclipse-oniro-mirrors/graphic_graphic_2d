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

#include "feature/color_picker/rs_color_picker_utils.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <fstream>
#include <limits>
#include <string>

#include "feature/color_picker/i_color_picker_manager.h"
#include "feature/color_picker/rs_color_picker_thread.h"
#include "feature/color_picker/rs_persistent_contrast_color_scheme.h"
#include "feature/color_picker/rs_hetero_color_picker.h"
#include "feature/persistent_property/rs_persistent_property_manager.h"

#include "common/rs_common_def.h"
#include "common/rs_optional_trace.h"
#include "draw/surface.h"
#include "drawable/rs_color_picker_drawable.h"
#include "drawable/rs_property_drawable_utils.h"
#include "image/gpu_context.h"
#include "pipeline/rs_context.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "pipeline/rs_render_node_map.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_log.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_high_performance_visual_engine.h"
#include "utils/data.h"

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
#include "include/gpu/ganesh/vk/GrVkBackendSemaphore.h"

#include "vulkan_context/native_buffer_utils.h"
#include "vulkan_context/rs_vulkan_context.h"

#endif

namespace OHOS::Rosen::RSColorPickerUtils {
namespace {
constexpr float RED_LUMINANCE_COEFF = 0.299f;
constexpr float GREEN_LUMINANCE_COEFF = 0.587f;
constexpr float BLUE_LUMINANCE_COEFF = 0.114f;

constexpr uint32_t FENCE_DEBUG_LOG_INTERVAL = 100;
std::atomic<int64_t> g_fenceFdCnt = 0;
std::atomic<uint64_t> g_fenceDebugEventCount = 0;

bool IsFloatToInt32Valid(float value)
{
    return std::isfinite(value) &&
        static_cast<double>(value) >= static_cast<double>(std::numeric_limits<int32_t>::min()) &&
        static_cast<double>(value) <= static_cast<double>(std::numeric_limits<int32_t>::max());
}

bool IsInt32AdditionValid(int32_t left, int32_t right)
{
    int64_t result = static_cast<int64_t>(left) + static_cast<int64_t>(right);
    return result >= std::numeric_limits<int32_t>::min() && result <= std::numeric_limits<int32_t>::max();
}

void LogFenceDebugEvent(int64_t fenceCount)
{
    auto eventCount = g_fenceDebugEventCount.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (eventCount % FENCE_DEBUG_LOG_INTERVAL == 0) {
        RS_LOGI("ColorPicker fence debug: liveFence= %{public}" PRId64, fenceCount);
    }
}

[[maybe_unused]] void TrackFenceCreate()
{
    auto fenceCount = g_fenceFdCnt.fetch_add(1, std::memory_order_acq_rel) + 1;
    LogFenceDebugEvent(fenceCount);
}

[[maybe_unused]] void TrackFenceDestroy()
{
    auto fenceCount = g_fenceFdCnt.fetch_sub(1, std::memory_order_acq_rel) - 1;
    LogFenceDebugEvent(fenceCount);
}

RectI GetColorPickerRect(const RSRenderNode& filterNode)
{
    const RectI& nodeAbsRect = filterNode.GetAbsRect();
    RectI colorPickerRect = nodeAbsRect;
    auto params = filterNode.GetRenderProperties().GetColorPicker();
    if (!params || !params->rect.has_value()) {
        return colorPickerRect;
    }

    const auto& customRect = params->rect.value();
    if (!IsFloatToInt32Valid(customRect.GetLeft()) || !IsFloatToInt32Valid(customRect.GetTop()) ||
        !IsFloatToInt32Valid(customRect.GetWidth()) || !IsFloatToInt32Valid(customRect.GetHeight())) {
        RS_LOGE("GetColorPickerRect: custom rect value is out of int32_t range");
        return colorPickerRect;
    }
    int32_t left = static_cast<int32_t>(customRect.GetLeft());
    int32_t top = static_cast<int32_t>(customRect.GetTop());
    int32_t width = static_cast<int32_t>(customRect.GetWidth());
    int32_t height = static_cast<int32_t>(customRect.GetHeight());
    if (!IsInt32AdditionValid(left, nodeAbsRect.left_) || !IsInt32AdditionValid(top, nodeAbsRect.top_)) {
        RS_LOGE("GetColorPickerRect: moving custom rect would overflow int32_t");
        return colorPickerRect;
    }
    int32_t movedLeft = left + nodeAbsRect.left_;
    int32_t movedTop = top + nodeAbsRect.top_;
    if (!IsInt32AdditionValid(movedLeft, width) || !IsInt32AdditionValid(movedTop, height)) {
        RS_LOGE("GetColorPickerRect: custom rect boundary would overflow int32_t");
        return colorPickerRect;
    }
    colorPickerRect.SetAll(left, top, width, height);
    colorPickerRect.Move(nodeAbsRect.left_, nodeAbsRect.top_);
    return colorPickerRect;
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
bool WaitFence(const sptr<SyncFence>& fence)
{
    RS_OPTIONAL_TRACE_FUNC();
    if (fence == nullptr) {
        return false;
    }
    constexpr uint32_t WAIT_TIME = 30; // ms
    int ret = fence->Wait(WAIT_TIME);
    auto fenceFd = fence->Get();
    if (ret < 0 && fenceFd != -1) {
        return false;
    }
    return true;
}

bool ExecColorPick(const std::weak_ptr<IColorPickerManager>& weakManager, ColorPickerInfo& info)
{
    RS_OPTIONAL_TRACE_NAME("ColorPicker::ExecColorPick");
    sptr<SyncFence> fence = new SyncFence(info.fenceFd_);
    auto manager = weakManager.lock();
    if (!manager) {
        RS_LOGE("ColorPicker: manager is null");
        return false;
    }

    std::shared_ptr<Drawing::GPUContext> gpuCtx;
    gpuCtx = RSColorPickerThread::Instance().GetShareGPUContext();
    if (!gpuCtx || !info.oldImage_) {
        RS_LOGE("ColorPicker: invalid GPU context or image");
        return false;
    }

    // Wait for GPU to finish writing to the texture before accessing it
    if (!WaitFence(fence)) {
        RS_LOGE("ColorPicker: fence wait failed");
        return false;
    }

    auto image = std::make_shared<Drawing::Image>();
    Drawing::TextureOrigin origin = Drawing::TextureOrigin::BOTTOM_LEFT;
    // clang-format off
    if (!image->BuildFromTexture(
        *gpuCtx, info.backendTexture_.GetTextureInfo(), origin, info.bitmapFormat_, info.colorSpace_)) {
        RS_LOGE("ColorPicker: BuildFromTexture failed");
        return false;
    }
    // clang-format on

    Drawing::ColorQuad colorPicked;
    image->SetHdrScale(info.hdrScale_);
    if (RSPropertyDrawableUtils::PickColor(gpuCtx, image, colorPicked)) {
        manager->HandleColorUpdate(colorPicked);
        return true;
    }
    RS_LOGE("ColorPicker: PickColor failed");
    return false;
}
#endif
} // namespace

// Note: SkiaImageInfo::SkColorSpaceToDrawingColorSpace rebuilds every non-null color space with
// ColorSpaceType::NO_TYPE (only the transfer function and matrix are kept), so sRGB and P3 are both
// reported as "notype" here. The color space name is only a coarse hint for on-site debugging.
std::string GetDumpColorSpaceName(const std::shared_ptr<Drawing::ColorSpace>& colorSpace)
{
    if (colorSpace == nullptr) {
        return "none";
    }
    switch (colorSpace->GetType()) {
        case Drawing::ColorSpace::ColorSpaceType::SRGB:
            return "srgb";
        case Drawing::ColorSpace::ColorSpaceType::SRGB_LINEAR:
            return "srgblinear";
        case Drawing::ColorSpace::ColorSpaceType::RGB:
            return "rgb";
        case Drawing::ColorSpace::ColorSpaceType::REF_IMAGE:
            return "refimage";
        case Drawing::ColorSpace::ColorSpaceType::NO_TYPE:
            return "notype";
        default:
            return "unknown";
    }
}

// Note: HDR offscreen buffers may use COLORTYPE_RGBA_F16, which is reported as "other" here and printed
// as "sdr" in the file name; only COLORTYPE_RGBA_1010102 is treated as HDR when building the name.
std::string GetDumpPixelFormatName(Drawing::ColorType colorType)
{
    switch (colorType) {
        case Drawing::COLORTYPE_RGBA_8888:
            return "rgba8888";
        case Drawing::COLORTYPE_BGRA_8888:
            return "bgra8888";
        case Drawing::COLORTYPE_RGB_565:
            return "rgb565";
        case Drawing::COLORTYPE_N32:
            return "n32";
        case Drawing::COLORTYPE_RGBA_1010102:
            return "rgba1010102";
        default:
            return "other";
    }
}

int64_t NowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Debug only: write the color picker dump file, the render thread may be stalled while dumping
bool WriteColorPickerDumpFile(const std::string& path, const void* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file.is_open()) {
        RS_LOGW("ColorPicker dump: open file failed, path=%{public}s", path.c_str());
        return false;
    }
    file.write(static_cast<const char*>(data), static_cast<std::streamsize>(size));
    file.close();
    if (!file) {
        RS_LOGW("ColorPicker dump: write file failed, path=%{public}s", path.c_str());
        return false;
    }
    return true;
}

// Debug only: dump the snapshot that is used for color picking. When the switch is on, the render thread
// encodes the PNG and writes it to disk synchronously, which may stall the render thread, increase power
// consumption and consume disk space (there is no rate limit or file rotation by design). Use it only for
// on-site debugging and turn it off after the issue is captured.
bool DumpColorPickerSnapshot(const std::shared_ptr<Drawing::Image>& snapshot, NodeId nodeId, bool enabled,
    Drawing::Surface* surface, const std::string& dumpDir)
{
    if (snapshot == nullptr || !enabled || surface == nullptr) {
        return false;
    }
    auto encoded = snapshot->EncodeToData(Drawing::EncodedImageFormat::PNG, 100);
    if (encoded == nullptr) {
        RS_LOGW("ColorPicker dump: encode png failed, nodeId=%{public}" PRIu64, static_cast<uint64_t>(nodeId));
        return false;
    }
    constexpr const char* colorPickerDumpDir = "/data/service/el0/render_service";
    const auto imageInfo = surface->GetImageInfo();
    // Note: the color type is the only reliable HDR signal here, Surface::GetHdrScale() is a no-op for
    // Skia backed surfaces and always returns 1.0f.
    const bool isHdr = imageInfo.GetColorType() == Drawing::COLORTYPE_RGBA_1010102;
    const std::string colorSpaceName = GetDumpColorSpaceName(imageInfo.GetColorSpace());
    const std::string pixelFormatName = GetDumpPixelFormatName(imageInfo.GetColorType());
    const std::string hdrName = isHdr ? "hdr" : "sdr";
    const std::string fileName = "cp_" + std::to_string(NowMs()) + "_node" + std::to_string(nodeId) + "_" +
                                 colorSpaceName + "_" + pixelFormatName + "_" + hdrName + ".png";
    const std::string path = (dumpDir.empty() ? colorPickerDumpDir : dumpDir) + "/" + fileName;
    const size_t size = encoded->GetSize();
    if (!WriteColorPickerDumpFile(path, encoded->GetData(), size)) {
        return false;
    }
    RS_LOGI("ColorPicker dump: nodeId=%{public}" PRIu64 " file=%{public}s size=%{public}zu",
        static_cast<uint64_t>(nodeId), path.c_str(), size);
    return true;
}

std::unique_ptr<ColorPickerInfo> CreateColorPickerInfo(Drawing::Surface* drawingSurface,
    const std::shared_ptr<Drawing::Image>& snapshot, std::weak_ptr<IColorPickerManager> manager)
{
    if (!drawingSurface || !snapshot) {
        RS_LOGE("CreateColorPickerInfo: drawingSurface or snapshot is null");
        return nullptr;
    }
    Drawing::TextureOrigin origin = Drawing::TextureOrigin::BOTTOM_LEFT;
    auto backendTexture = snapshot->GetBackendTexture(false, &origin);
    if (!backendTexture.IsValid()) {
        RS_LOGE("CreateColorPickerInfo: backendTexture is invalid");
        return nullptr;
    }

    auto imageInfo = drawingSurface->GetImageInfo();
    auto colorSpace = imageInfo.GetColorSpace();
    Drawing::BitmapFormat bitmapFormat = { imageInfo.GetColorType(), imageInfo.GetAlphaType() };
    float hdrScale = drawingSurface->GetHdrScale();
    return std::make_unique<ColorPickerInfo>(colorSpace, bitmapFormat, backendTexture, snapshot, manager, hdrScale);
}

float CalculateLuminance(Drawing::ColorQuad color)
{
    auto red = Drawing::Color::ColorQuadGetR(color);
    auto green = Drawing::Color::ColorQuadGetG(color);
    auto blue = Drawing::Color::ColorQuadGetB(color);
    return red * RED_LUMINANCE_COEFF + green * GREEN_LUMINANCE_COEFF + blue * BLUE_LUMINANCE_COEFF;
}

void ScheduleColorPickWithSemaphore(Drawing::Surface& surface, std::weak_ptr<IColorPickerManager> weakManager,
    std::unique_ptr<ColorPickerInfo> info, Drawing::GPUContext& gpuCtx, RenderEngineType renderEngineType)
{
    RS_OPTIONAL_TRACE_NAME("ColorPicker::ScheduleColorPickWithSemaphore");
    if (!info) {
        RS_LOGE("ScheduleColorPickWithSemaphore: ColorPickerInfo is null");
        return;
    }

    // Create semaphore and fence for GPU task chaining
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
    if (!RSSystemProperties::IsUseVulkan()) {
        RS_LOGW("ScheduleColorPickWithSemaphore: Vulkan backend is not active");
        return;
    }
    auto vkInterface = RsVulkanContext::Get(renderEngineType).GetRsVulkanInterface();
    VkSemaphore semaphore;
    if (NativeBufferUtils::CreateVkSemaphore(vkInterface, semaphore) != VK_SUCCESS) {
        RS_LOGE("ScheduleColorPickWithSemaphore: Failed to create Vulkan semaphore");
        return;
    }
    GrBackendSemaphore backendSemaphore = GrBackendSemaphores::MakeVk(semaphore);
    auto* destroyInfo = new DestroySemaphoreInfo(vkInterface->vkDestroySemaphore, vkInterface->GetDevice(), semaphore);

    Drawing::FlushInfo flushInfo;
    flushInfo.backendSurfaceAccess = true;
    flushInfo.numSemaphores = 1;
    flushInfo.backendSemaphore = static_cast<void*>(&backendSemaphore);
    flushInfo.finishedProc = [](void* context) { DestroySemaphoreInfo::DestroySemaphore(context); };
    flushInfo.finishedContext = destroyInfo;
    surface.Flush(&flushInfo);
    gpuCtx.Submit();
    // Get fence fd from semaphore right after flush
    NativeBufferUtils::GetFenceFdFromSemaphore(vkInterface, semaphore, info->fenceFd_);
    if (info->fenceFd_ == -1) {
        RS_LOGE("ScheduleColorPickWithSemaphore: failed to get fence fd from semaphore");
        DestroySemaphoreInfo::DestroySemaphore(destroyInfo);
        return;
    }
    TrackFenceCreate();

    // Post task directly to ColorPickerThread with fence for GPU synchronization
    auto infoPtr = info.release();
    RSColorPickerThread::Instance().PostTask(
        [infoPtr, destroyInfo]() {
            ExecColorPick(infoPtr->manager_, *infoPtr);
            TrackFenceDestroy();
            DestroySemaphoreInfo::DestroySemaphore(destroyInfo); // semaphore inits with ref count = 2
            delete infoPtr;
        },
        0);
#else
    return;
#endif
}

std::pair<Drawing::ColorQuad, Drawing::ColorQuad> GetColorForPlaceholder(ColorPlaceholder placeholder)
{
    // clang-format off
    static const std::unordered_map<ColorPlaceholder, std::pair<Drawing::ColorQuad, Drawing::ColorQuad>>
        PLACEHOLDER_TO_COLOR {
#define COLOR_PLACEHOLDER_ENTRY(name, dark, light) \
            { ColorPlaceholder::name, { dark, light } },
#include "feature/color_picker/rs_color_placeholder_mapping_def.in"
#undef COLOR_PLACEHOLDER_ENTRY
        };
    // clang-format on
    if (auto it = PLACEHOLDER_TO_COLOR.find(placeholder); it != PLACEHOLDER_TO_COLOR.end()) {
        return it->second;
    }
    return std::make_pair(Drawing::Color::COLOR_BLACK, Drawing::Color::COLOR_WHITE);
}

Drawing::ColorQuad InterpolateColor(Drawing::ColorQuad start, Drawing::ColorQuad end, float fraction)
{
    if (ROSEN_NE(std::clamp(fraction, 0.f, 1.f), fraction)) {
        return end;
    }
    auto lerp = [](uint32_t a, uint32_t b, float t) {
        return static_cast<uint32_t>(static_cast<float>(a) + (static_cast<float>(b) - static_cast<float>(a)) * t);
    };
    auto a =
        static_cast<uint32_t>(lerp(Drawing::Color::ColorQuadGetA(start), Drawing::Color::ColorQuadGetA(end), fraction));
    auto r =
        static_cast<uint32_t>(lerp(Drawing::Color::ColorQuadGetR(start), Drawing::Color::ColorQuadGetR(end), fraction));
    auto g =
        static_cast<uint32_t>(lerp(Drawing::Color::ColorQuadGetG(start), Drawing::Color::ColorQuadGetG(end), fraction));
    auto b =
        static_cast<uint32_t>(lerp(Drawing::Color::ColorQuadGetB(start), Drawing::Color::ColorQuadGetB(end), fraction));
    return Drawing::Color::ColorQuadSetARGB(a, r, g, b);
}

// render thread
bool ExtractSnapshotAndScheduleColorPick(RSPaintFilterCanvas& canvas,
    const Drawing::Rect* rect, const std::shared_ptr<IColorPickerManager>& manager, NodeId filterId)
{
    RS_OPTIONAL_TRACE_NAME("ColorPicker::ExtractSnapshotAndScheduleColorPick");
    if (!rect) {
        RS_LOGE("ExtractSnapshotAndScheduleColorPick: rect is null");
        return false;
    }

    canvas.Save();
    canvas.ClipRect(*rect, Drawing::ClipOp::INTERSECT, false);
    Drawing::RectI snapshotIBounds = canvas.GetRoundInDeviceClipBounds();
    canvas.Restore();

    auto drawingSurface = canvas.GetSurface();
    if (!drawingSurface) {
        RS_LOGE("ExtractSnapshotAndScheduleColorPick: surface is null");
        return false;
    }

    std::shared_ptr<Drawing::Image> snapshot;
    if (HveFilter::GetHveFilter().HasValidFilterNode(canvas, filterId)) {
        snapshot = HveFilter::GetHveFilter().SampleLayer(canvas, snapshotIBounds, filterId);
    } else {
        snapshot = drawingSurface->GetImageSnapshot(snapshotIBounds, false);
    }
    if (!snapshot) {
        RS_LOGE("ExtractSnapshotAndScheduleColorPick: snapshot is null");
        return false;
    }

    DumpColorPickerSnapshot(snapshot, filterId, RSSystemProperties::GetColorPickerDumpEnabled(), drawingSurface);

    // clang-format off
    // Try accelerated (hetero) color picker first
    if (RSHeteroColorPicker::Instance().GetColor(
        [manager](Drawing::ColorQuad& newColor) { manager->HandleColorUpdate(newColor); }, canvas, snapshot)) {
        return true;
    }
    // clang-format on

    // Fall back to standard color picker with semaphore
#ifdef RS_ENABLE_GPU
    auto gpuCtx = canvas.GetGPUContext();
#else
    std::shared_ptr<Drawing::GPUContext> gpuCtx = nullptr;
#endif
    if (!gpuCtx) {
        RS_LOGE("ExtractSnapshotAndScheduleColorPick: gpuContext is null");
        return false;
    }
    auto weakManager = std::weak_ptr<IColorPickerManager>(manager);
    auto colorPickerInfo = CreateColorPickerInfo(drawingSurface, snapshot, weakManager);
    ScheduleColorPickWithSemaphore(*drawingSurface, weakManager, std::move(colorPickerInfo), *gpuCtx,
        canvas.GetRenderEngineType());
    return true;
}

std::unordered_set<NodeId> CollectColorPickerNodeIds(
    const std::vector<std::shared_ptr<RSRenderNode>>& surfaces, const RSRenderNodeMap& nodeMap)
{
    RS_OPTIONAL_TRACE_NAME("ColorPicker::CollectColorPickerNodeIds");
    std::unordered_set<NodeId> colorPickerNodeIds;
    std::for_each(surfaces.begin(), surfaces.end(), [&nodeMap, &colorPickerNodeIds](auto& node) {
        auto surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(node);
        if (!surfaceNode) {
            return;
        }
        for (auto& child : surfaceNode->GetVisibleFilterChild()) {
            auto filterNode = nodeMap.GetRenderNode<RSRenderNode>(child);
            if (filterNode && filterNode->HasColorPickerDrawable()) {
                colorPickerNodeIds.insert(child);
            }
        }
    });
    return colorPickerNodeIds;
}

namespace {
inline bool InPrepareState(const RSRenderNode& filterNode)
{
    auto drawable = filterNode.GetColorPickerDrawable();
    return drawable && drawable->GetState() == DrawableV2::ColorPickerState::PREPARING;
}
} // namespace

bool DirtyInCurrentSurface(const RSRenderNode& filterNode, const RectI& dirtyRect)
{
    if (!InPrepareState(filterNode)) {
        return false;
    }
    return dirtyRect.Intersect(GetColorPickerRect(filterNode));
}

bool DirtyInCurrentSurface(const RSRenderNode& filterNode, const RectI& dirtyRect,
    const std::shared_ptr<DrawableV2::RSColorPickerDrawable>& drawable)
{
    if (!drawable || drawable->GetState() != DrawableV2::ColorPickerState::PREPARING) {
        return false;
    }
    return dirtyRect.Intersect(GetColorPickerRect(filterNode));
}

bool DirtyInSurfacesBelow(const RSRenderNode& filterNode, const std::vector<std::shared_ptr<RSRenderNode>>& surfaces)
{
    if (!InPrepareState(filterNode)) {
        return false;
    }

    RectI colorPickerRect = GetColorPickerRect(filterNode);
    for (auto it = surfaces.rbegin(); it != surfaces.rend(); ++it) {
        auto surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(*it);
        if (!surfaceNode) {
            continue;
        }
        if (surfaceNode == filterNode.GetInstanceRootNode()) {
            break;
        }
        auto dirtyManager = surfaceNode->GetDirtyManager();
        if (!dirtyManager) {
            continue;
        }

        const auto dirtyRegion = dirtyManager->GetCurrentFrameDirtyRegion();
        if (dirtyRegion.Intersect(colorPickerRect)) {
            RS_OPTIONAL_TRACE_NAME_FMT("color picker rect %s intersects with dirty surface %s, dirty rect = %s",
                colorPickerRect.ToString().c_str(), surfaceNode->GetName().c_str(), dirtyRegion.ToString().c_str());
            return true;
        }
    }
    return false;
}

void RestoreContrastColorScheme(RSRenderNode& node)
{
    auto context = node.GetContext().lock();
    if (context == nullptr) {
        return;
    }

    auto property = context->GetMutablePersistentPropertyManager().GetAs<RSPersistentContrastColorScheme>(
        node.GetId(), PersistentPropertyType::CONTRAST_COLOR_SCHEME);
    if (property == nullptr) {
        return;
    }

    auto contrastColorScheme = property->GetValue();
    node.GetMutableRenderProperties().SetLastContrastColorScheme(contrastColorScheme);
    context->GetMutablePersistentPropertyManager().Clear(node.GetId(), PersistentPropertyType::CONTRAST_COLOR_SCHEME);
}
} // namespace OHOS::Rosen::RSColorPickerUtils
