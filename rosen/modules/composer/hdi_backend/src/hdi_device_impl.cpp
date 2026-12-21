/*
 * Copyright (c) 2021-2022 Huawei Device Co., Ltd.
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

#include "hdi_device_impl.h"
#include "hdi_log.h"
#include <cinttypes>
#include <cstddef>
#include <cstdlib>
#include <mutex>
#include <scoped_bytrace.h>
#include <securec.h>
#include "platform/common/rs_log.h"
#include "v1_6/include/idisplay_composer_interface.h"
#include "v1_0/idisplay_composer.h"

#define CHECK_FUNC(composerSptr)                                     \
    do {                                                             \
        if ((composerSptr) == nullptr) {                             \
            RS_LOGD_IF(DEBUG_COMPOSER, "[%{public}s]composerSptr is nullptr.", __func__); \
            return GRAPHIC_DISPLAY_NULL_PTR;                         \
        }                                                            \
    } while (0)

#define CHECK_FUNC_RETURN_BOOL(composerSptr)                                     \
    do {                                                             \
        if ((composerSptr) == nullptr) {                             \
            RS_LOGD_IF(DEBUG_COMPOSER, "[%{public}s]composerSptr is nullptr.", __func__); \
            return false;                         \
        }                                                            \
    } while (0)

namespace OHOS {
namespace Rosen {
namespace {
using namespace OHOS::HDI::Display::Composer::V1_0;
using namespace OHOS::HDI::Display::Composer::V1_1;
using namespace OHOS::HDI::Display::Composer::V1_2;
using namespace OHOS::HDI::Display::Composer::V1_3;
using namespace OHOS::HDI::Display::Composer::V1_4;
using namespace OHOS::HDI::Display::Composer::V1_5;
using namespace OHOS::HDI::Display::Composer::V1_6;
using IDisplayComposerInterfaceSptr_v5 = sptr<Composer::V1_5::IDisplayComposerInterface>;
using IDisplayComposerInterfaceSptr_v6 = sptr<Composer::V1_6::IDisplayComposerInterface>;
using IDisplayComposerServiceExistSptr = sptr<OHOS::HDI::Display::Composer::V1_0::IDisplayComposer>;
static IDisplayComposerInterfaceSptr_v5 g_composer;
static IDisplayComposerInterfaceSptr_v6 g_composer_v6;
static IDisplayComposerServiceExistSptr g_composer_service;
constexpr int GET_COMPOSER_DELAY_TIME = 20 * 1000;
}

class HwcDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    explicit HwcDeathRecipient(OnHwcDeadCallback callback = nullptr, void *data = nullptr)
        : deathCbFunc_(callback), data_(data) {}
    void OnRemoteDied(const wptr<IRemoteObject> &object) override
    {
        if (deathCbFunc_ != nullptr) {
            HLOGI("%{public}s: notify the death event of composer to RS", __func__);
            deathCbFunc_(data_);
        }
    }
private:
    OnHwcDeadCallback deathCbFunc_;
    void *data_;
};

HdiDeviceImpl::HdiDeviceImpl()
{
}

HdiDeviceImpl::~HdiDeviceImpl()
{
    Destroy();
}

bool HdiDeviceImpl::Init()
{
    while (g_composer_service == nullptr) {
        IDisplayComposerServiceExistSptr remote = OHOS::HDI::Display::Composer::V1_0::IDisplayComposer::Get();
        if (remote != nullptr) {
            g_composer_service = remote;
            HLOGI("%{public}s:get display_composer_service remote object success!", __func__);
            break;
        }
        HLOGD("%{public}s:get display_composer_service remote object failed!", __func__);
        usleep(GET_COMPOSER_DELAY_TIME);
    }
    if (g_composer != nullptr) {
        return true;
    }
    g_composer_v6 = Composer::V1_6::IDisplayComposerInterface::Get();
    if (g_composer_v6 != nullptr) {
        g_composer = g_composer_v6;
        return true;
    }
    HLOGI("Composer::V1_6::IDisplayComposerInterface::Get fail, fallback to lower version");
    g_composer = Composer::V1_5::IDisplayComposerInterface::Get();
    if (g_composer != nullptr) {
        return true;
    }
    HLOGW("Composer::V1_5::IDisplayComposerInterface::Get fail, fallback to lower version");
    return false;
}

void HdiDeviceImpl::Destroy()
{
    g_composer = nullptr;
    g_composer_v6 = nullptr;
    g_composer_service = nullptr;
}

/* set & get device screen info begin */
int32_t HdiDeviceImpl::GetPanelPowerStatus(uint32_t devId, GraphicPanelPowerStatus& status)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    Composer::V1_4::PanelPowerStatus hdiStatus;
    int32_t ret = composer->GetPanelPowerStatus(devId, hdiStatus);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        status = static_cast<GraphicPanelPowerStatus>(hdiStatus);
    }
    return ret;
}

int32_t HdiDeviceImpl::RegHotPlugCallback(HotPlugCallback callback, void *data)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->RegHotPlugCallback(callback, data);
}

bool HdiDeviceImpl::RegHwcDeadCallback(OnHwcDeadCallback callback, void *data)
{
    auto composer = g_composer;
    CHECK_FUNC_RETURN_BOOL(composer);
    sptr<HwcDeathRecipient> recipient = new HwcDeathRecipient(callback, data);
    return composer->AddDeathRecipient(recipient);
}

int32_t HdiDeviceImpl::RegRefreshCallback(RefreshCallback callback, void *data)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->RegRefreshCallback(callback, data);
}

int32_t HdiDeviceImpl::RegScreenVBlankCallback(uint32_t screenId, VBlankCallback callback, void *data)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->RegDisplayVBlankCallback(screenId, callback, data);
}

int32_t HdiDeviceImpl::RegScreenVBlankIdleCallback(OnVBlankIdleCallback callback, void *data)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->RegDisplayVBlankIdleCallback(callback, data);
}

int32_t HdiDeviceImpl::SetScreenConstraint(uint32_t screenId, uint64_t frameId, uint64_t timestamp, uint32_t type)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayConstraint(screenId, frameId, timestamp, type);
}

int32_t HdiDeviceImpl::SetDisplayProperty(uint32_t screenId, uint32_t propertyId, uint64_t propertyValue)
{
    HLOGI("SetDisplayProperty, screenId:%{public}u, propertyId:%{public}u, propertyValue:%{public}" PRIu64 "",
          screenId, propertyId, propertyValue);
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayProperty(screenId, propertyId, propertyValue);
}

int32_t HdiDeviceImpl::GetDisplayProperty(uint32_t screenId, uint32_t propertyId, uint64_t& propertyValue)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayProperty(screenId, propertyId, propertyValue);
}

int32_t HdiDeviceImpl::SetScreenVsyncEnabled(uint32_t screenId, bool enabled)
{
    HLOGD("SetScreenVsyncEnabled, screenId:%{public}u, enabled:%{public}d", screenId, enabled);
    ScopedBytrace trace("SetScreenVsyncEnabled, screenId:" + std::to_string(screenId) +
                        ", enabled:" + std::to_string(enabled));
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayVsyncEnabled(screenId, enabled);
}

int32_t HdiDeviceImpl::GetScreenCapability(uint32_t screenId, GraphicDisplayCapability &info)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    DisplayCapability hdiInfo;
    uint32_t propertyId = Composer::V1_4::DisplayPropertyID::DISPLAY_PROPERTY_ID_SKIP_VALIDATE;
    uint64_t propertyValue;
    int32_t ret = composer->GetDisplayCapability(screenId, hdiInfo);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        info.name = hdiInfo.name;
        info.type = static_cast<GraphicInterfaceType>(hdiInfo.type);
        info.phyWidth = hdiInfo.phyWidth;
        info.phyHeight = hdiInfo.phyHeight;
        info.supportLayers = hdiInfo.supportLayers;
        info.virtualDispCount = hdiInfo.virtualDispCount;
        info.supportWriteBack = hdiInfo.supportWriteBack;
        info.propertyCount = hdiInfo.propertyCount;
        info.props.clear();
        info.props.reserve(hdiInfo.propertyCount);
        for (uint32_t i = 0; i < hdiInfo.propertyCount; i++) {
            GraphicPropertyObject graphicProperty = {
                .name = hdiInfo.props[i].name,
                .propId = hdiInfo.props[i].propId,
                .value = hdiInfo.props[i].value,
            };
            info.props.emplace_back(graphicProperty);
        }
    }

    (void)composer->GetDisplayProperty(screenId, propertyId, propertyValue);
    return ret;
}

int32_t HdiDeviceImpl::GetScreenSupportedModes(uint32_t screenId, std::vector<GraphicDisplayModeInfo> &modes)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<DisplayModeInfo> hdiModes;
    int32_t ret = composer->GetDisplaySupportedModes(screenId, hdiModes);
    if (ret != GRAPHIC_DISPLAY_SUCCESS) {
        HLOGE("Get screen supported modes failed, ret is %{public}d.", ret);
        return ret;
    }

    modes.clear();
    modes.reserve(hdiModes.size());
    for (auto iter = hdiModes.begin(); iter != hdiModes.end(); iter++) {
        GraphicDisplayModeInfo tempMode = {
            .width = iter->width,
            .height = iter->height,
            .freshRate = iter->freshRate,
            .id = iter->id,
        };
        modes.emplace_back(tempMode);
    }
    return ret;
}

int32_t HdiDeviceImpl::GetScreenMode(uint32_t screenId, uint32_t &modeId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayMode(screenId, modeId);
}

int32_t HdiDeviceImpl::SetScreenMode(uint32_t screenId, uint32_t modeId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayMode(screenId, modeId);
}

int32_t HdiDeviceImpl::SetScreenActiveRect(uint32_t screenId, const GraphicIRect& activeRect)
{
    if (activeRect.w <= 0 || activeRect.h <= 0) {
        return GRAPHIC_DISPLAY_PARAM_ERR;
    }
    auto composer = g_composer;
    CHECK_FUNC(composer);
    IRect hdiActiveRect {
        .x = activeRect.x,
        .y = activeRect.y,
        .w = activeRect.w,
        .h = activeRect.h,
    };
    return composer->SetDisplayActiveRegion(screenId, hdiActiveRect);
}

int32_t HdiDeviceImpl::SetScreenOverlayResolution(uint32_t screenId, uint32_t width, uint32_t height)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayOverlayResolution(screenId, width, height);
}

int32_t HdiDeviceImpl::GetScreenPowerStatus(uint32_t screenId, GraphicDispPowerStatus &status)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    Composer::V1_0::DispPowerStatus hdiStatus;
    int32_t ret = composer->GetDisplayPowerStatus(screenId, hdiStatus);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        status = static_cast<GraphicDispPowerStatus>(hdiStatus);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetScreenPowerStatus(uint32_t screenId, GraphicDispPowerStatus status)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayPowerStatus(screenId, static_cast<Composer::V1_0::DispPowerStatus>(status));
}

int32_t HdiDeviceImpl::GetScreenBacklight(uint32_t screenId, uint32_t &level)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayBacklight(screenId, level);
}

int32_t HdiDeviceImpl::SetScreenBacklight(uint32_t screenId, uint32_t level)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayBacklight(screenId, level);
}

int32_t HdiDeviceImpl::PrepareScreenLayers(uint32_t screenId, bool &needFlush)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->PrepareDisplayLayers(screenId, needFlush);
}

int32_t HdiDeviceImpl::GetScreenCompChange(uint32_t screenId, std::vector<uint32_t> &layersId,
                                           std::vector<int32_t> &types)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayCompChange(screenId, layersId, types);
}

int32_t HdiDeviceImpl::SetScreenClientBuffer(uint32_t screenId, const BufferHandle *buffer, uint32_t cacheIndex,
                                             const sptr<SyncFence> &fence)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    if ((buffer == nullptr && cacheIndex == INVALID_BUFFER_CACHE_INDEX) || fence == nullptr) {
        return GRAPHIC_DISPLAY_PARAM_ERR;
    }

    return composer->SetDisplayClientBuffer(screenId, buffer, cacheIndex, fence->Get());
}

int32_t HdiDeviceImpl::SetScreenClientBufferCacheCount(uint32_t screen, uint32_t count)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    if (count == 0 || count > SURFACE_MAX_QUEUE_SIZE) {
        return GRAPHIC_DISPLAY_PARAM_ERR;
    }
    return composer->SetClientBufferCacheCount(screen, count);
}

int32_t HdiDeviceImpl::SetScreenClientDamage(uint32_t screenId, const std::vector<GraphicIRect> &damageRect)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<IRect> hdiDamageRect;
    for (auto iter = damageRect.begin(); iter != damageRect.end(); iter++) {
        IRect tempDamageRect = {
            .x = iter->x,
            .y = iter->y,
            .w = iter->w,
            .h = iter->h,
        };
        hdiDamageRect.emplace_back(tempDamageRect);
    }
    return composer->SetDisplayClientDamage(screenId, hdiDamageRect);
}

int32_t HdiDeviceImpl::GetScreenSupportedColorGamuts(uint32_t screenId, std::vector<GraphicColorGamut> &gamuts)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<ColorGamut> hdiGamuts;
    int32_t ret = composer->GetDisplaySupportedColorGamuts(screenId, hdiGamuts);
    if (ret != GRAPHIC_DISPLAY_SUCCESS) {
        return ret;
    }

    gamuts.clear();
    gamuts.reserve(hdiGamuts.size());
    for (auto iter = hdiGamuts.begin(); iter != hdiGamuts.end(); iter++) {
        GraphicColorGamut tempGamut = static_cast<GraphicColorGamut>(*iter);
        gamuts.emplace_back(tempGamut);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetScreenColorGamut(uint32_t screenId, GraphicColorGamut gamut)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayColorGamut(screenId, static_cast<ColorGamut>(gamut));
}

int32_t HdiDeviceImpl::GetScreenColorGamut(uint32_t screenId, GraphicColorGamut &gamut)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    ColorGamut hdiGamut;
    int32_t ret = composer->GetDisplayColorGamut(screenId, hdiGamut);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        gamut = static_cast<GraphicColorGamut>(hdiGamut);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetScreenGamutMap(uint32_t screenId, GraphicGamutMap gamutMap)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayGamutMap(screenId, static_cast<GamutMap>(gamutMap));
}

int32_t HdiDeviceImpl::GetScreenGamutMap(uint32_t screenId, GraphicGamutMap &gamutMap)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    GamutMap hdiGamutMap;
    int32_t ret = composer->GetDisplayGamutMap(screenId, hdiGamutMap);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        gamutMap = static_cast<GraphicGamutMap>(hdiGamutMap);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetScreenColorTransform(uint32_t screenId, const std::vector<float> &matrix)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayColorTransform(screenId, matrix);
}

int32_t HdiDeviceImpl::GetHDRCapabilityInfos(uint32_t screenId, GraphicHDRCapability &info)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    HDRCapability hdiInfo;
    int32_t ret = composer->GetHDRCapabilityInfos(screenId, hdiInfo);
    if (ret != GRAPHIC_DISPLAY_SUCCESS) {
        return ret;
    }
    uint32_t formatCount = std::min<uint32_t>(hdiInfo.formatCount, hdiInfo.formats.size());
    info.formats.clear();
    info.formats.reserve(formatCount);
    info.formatCount = formatCount;
    for (uint32_t i = 0; i < formatCount; i++) {
        info.formats.emplace_back(static_cast<GraphicHDRFormat>(hdiInfo.formats[i]));
    }
    info.maxLum = hdiInfo.maxLum;
    info.maxAverageLum = hdiInfo.maxAverageLum;
    info.minLum = hdiInfo.minLum;
    return ret;
}

int32_t HdiDeviceImpl::GetSupportedMetaDataKey(uint32_t screenId, std::vector<GraphicHDRMetadataKey> &keys)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<HDRMetadataKey> hdiKeys;
    int32_t ret = composer->GetSupportedMetadataKey(screenId, hdiKeys);
    if (ret != GRAPHIC_DISPLAY_SUCCESS) {
        return ret;
    }
    keys.clear();
    keys.reserve(hdiKeys.size());
    for (auto iter = hdiKeys.begin(); iter != hdiKeys.end(); iter++) {
        keys.emplace_back(static_cast<GraphicHDRMetadataKey>(*iter));
    }
    return ret;
}

int32_t HdiDeviceImpl::Commit(uint32_t screenId, sptr<SyncFence> &fence)
{
    ScopedBytrace bytrace(__func__);
    auto composer = g_composer;
    CHECK_FUNC(composer);
    int32_t fenceFd = -1;
    int32_t ret = composer->Commit(screenId, fenceFd);

    if (fenceFd >= 0) {
        fence = new SyncFence(fenceFd);
    } else {
        fence = new SyncFence(-1);
    }

    return ret;
}

int32_t HdiDeviceImpl::CommitAndGetReleaseFence(uint32_t screenId, sptr<SyncFence> &fence, int32_t &skipState,
    bool &needFlush, std::vector<uint32_t> &layers, std::vector<sptr<SyncFence>> &fences, bool isValidated)
{
    ScopedBytrace bytrace(__func__);
    auto composer = g_composer;
    CHECK_FUNC(composer);
    int32_t fenceFd = -1;
    std::vector<int32_t> fenceFds;

    int32_t ret = composer->CommitAndGetReleaseFence(
        screenId, fenceFd, skipState, needFlush, layers, fenceFds, isValidated);

    if (skipState == 0 || fenceFd >= 0) {
        fence = new SyncFence(fenceFd);
    } else {
        fence = new SyncFence(-1);
    }

    size_t fencesNum = fenceFds.size();
    fences.resize(fencesNum);
    for (size_t i = 0; i < fencesNum; i++) {
        if (fenceFds[i] >= 0) {
            fences[i] = new SyncFence(fenceFds[i]);
        } else {
            fences[i] = new SyncFence(-1);
        }
    }
    return ret;
}

int32_t HdiDeviceImpl::GetDisplayIdentificationData(uint32_t screenId, uint8_t& outPort, std::vector<uint8_t>& edidData)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayIdentificationData(screenId, outPort, edidData);
}

int32_t HdiDeviceImpl::GetScreenConnectionType(uint32_t screenId, GraphicDisplayConnectionType& outType)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    Composer::V1_4::DisplayConnectionType displayConnectionType;
    int32_t ret = composer->GetDisplayConnectionType(screenId, displayConnectionType);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        outType = static_cast<GraphicDisplayConnectionType>(displayConnectionType);
    }
    return ret;
}
/* set & get device screen info end */

/* set & get device layer info begin */
int32_t HdiDeviceImpl::SetLayerAlpha(uint32_t screenId, uint32_t layerId, const GraphicLayerAlpha &alpha)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    LayerAlpha hdiLayerAlpha = {
        .enGlobalAlpha = alpha.enGlobalAlpha,
        .enPixelAlpha = alpha.enPixelAlpha,
        .alpha0 = alpha.alpha0,
        .alpha1 = alpha.alpha1,
        .gAlpha = alpha.gAlpha,
    };
    return composer->SetLayerAlpha(screenId, layerId, hdiLayerAlpha);
}

int32_t HdiDeviceImpl::SetLayerSize(uint32_t screenId, uint32_t layerId, const GraphicIRect &layerRect)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    IRect hdiLayerRect = {
        .x = layerRect.x,
        .y = layerRect.y,
        .w = layerRect.w,
        .h = layerRect.h,
    };
    return composer->SetLayerRegion(screenId, layerId, hdiLayerRect);
}

int32_t HdiDeviceImpl::SetTransformMode(uint32_t screenId, uint32_t layerId, GraphicTransformType type)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    TransformType hdiType = static_cast<TransformType>(type);
    return composer->SetLayerTransformMode(screenId, layerId, hdiType);
}

int32_t HdiDeviceImpl::SetLayerVisibleRegion(uint32_t screenId, uint32_t layerId,
                                             const std::vector<GraphicIRect> &visible)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<IRect> hdiVisibleRects;
    for (auto iter = visible.begin(); iter != visible.end(); iter++) {
        IRect tempVisibleRect = {
            .x = iter->x,
            .y = iter->y,
            .w = iter->w,
            .h = iter->h,
        };
        hdiVisibleRects.emplace_back(tempVisibleRect);
    }
    return composer->SetLayerVisibleRegion(screenId, layerId, hdiVisibleRects);
}

int32_t HdiDeviceImpl::SetLayerDirtyRegion(uint32_t screenId, uint32_t layerId,
                                           const std::vector<GraphicIRect> &dirtyRegions)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<IRect> hdiDirtyRegions;
    for (auto iter = dirtyRegions.begin(); iter != dirtyRegions.end(); iter++) {
        IRect hdiDirtyRect = {
            .x = iter->x,
            .y = iter->y,
            .w = iter->w,
            .h = iter->h,
        };
        hdiDirtyRegions.emplace_back(hdiDirtyRect);
    }
    return composer->SetLayerDirtyRegion(screenId, layerId, hdiDirtyRegions);
}

int32_t HdiDeviceImpl::SetLayerBuffer(uint32_t screenId, uint32_t layerId, const GraphicLayerBuffer &layerBuffer)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    if ((layerBuffer.handle == nullptr && layerBuffer.cacheIndex == INVALID_BUFFER_CACHE_INDEX) ||
        layerBuffer.acquireFence == nullptr) {
        return GRAPHIC_DISPLAY_PARAM_ERR;
    }
    int32_t fenceFd = (layerBuffer.acquireFence)->Get();
    return composer->SetLayerBuffer(screenId, layerId, layerBuffer.handle, layerBuffer.cacheIndex,
        fenceFd, layerBuffer.deletingList);
}

int32_t HdiDeviceImpl::SetLayerCompositionType(uint32_t screenId, uint32_t layerId, GraphicCompositionType type)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    Composer::V1_0::CompositionType hdiType = static_cast<Composer::V1_0::CompositionType>(type);
    return composer->SetLayerCompositionType(screenId, layerId, hdiType);
}

int32_t HdiDeviceImpl::SetLayerBlendType(uint32_t screenId, uint32_t layerId, GraphicBlendType type)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    BlendType hdiBlendType = static_cast<BlendType>(type);
    return composer->SetLayerBlendType(screenId, layerId, hdiBlendType);
}

int32_t HdiDeviceImpl::SetLayerCrop(uint32_t screenId, uint32_t layerId, const GraphicIRect &crop)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    IRect hdiCropRect = {
        .x = crop.x,
        .y = crop.y,
        .w = crop.w,
        .h = crop.h,
    };
    return composer->SetLayerCrop(screenId, layerId, hdiCropRect);
}

int32_t HdiDeviceImpl::SetLayerZorder(uint32_t screenId, uint32_t layerId, uint32_t zorder)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetLayerZorder(screenId, layerId, zorder);
}

int32_t HdiDeviceImpl::SetLayerPreMulti(uint32_t screenId, uint32_t layerId, bool isPreMulti)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetLayerPreMulti(screenId, layerId, isPreMulti);
}

int32_t HdiDeviceImpl::SetLayerColor(uint32_t screenId, uint32_t layerId, GraphicLayerColor layerColor)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    LayerColor color = {
        .r = layerColor.r,
        .g = layerColor.g,
        .b = layerColor.b,
        .a = layerColor.a
    };

    HLOGD("SetLayerColor screenId:%{public}u, layerId:%{public}u", screenId, layerId);

    return composer->SetLayerColor(screenId, layerId, color);
}

int32_t HdiDeviceImpl::SetLayerColorTransform(uint32_t screenId, uint32_t layerId, const std::vector<float> &matrix)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetLayerColorTransform(screenId, layerId, matrix);
}

int32_t HdiDeviceImpl::SetLayerColorDataSpace(uint32_t screenId, uint32_t layerId, GraphicColorDataSpace colorSpace)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    ColorDataSpace hdiColorDataSpace = static_cast<ColorDataSpace>(colorSpace);
    return composer->SetLayerColorDataSpace(screenId, layerId, hdiColorDataSpace);
}

int32_t HdiDeviceImpl::GetLayerColorDataSpace(uint32_t screenId, uint32_t layerId, GraphicColorDataSpace &colorSpace)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    ColorDataSpace hdiColorDataSpace = COLOR_DATA_SPACE_UNKNOWN;
    int32_t ret = composer->GetLayerColorDataSpace(screenId, layerId, hdiColorDataSpace);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        colorSpace = static_cast<GraphicColorDataSpace>(hdiColorDataSpace);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetLayerMetaData(uint32_t screenId, uint32_t layerId,
                                        const std::vector<GraphicHDRMetaData> &metaData)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    std::vector<HDRMetaData> hdiMetaDatas;
    std::size_t metaDataSize = metaData.size();
    for (std::size_t i = 0; i < metaDataSize; i++) {
        HDRMetaData hdiMetaData = {
            .key = static_cast<HDRMetadataKey>(metaData[i].key),
            .value = metaData[i].value,
        };
        hdiMetaDatas.emplace_back(hdiMetaData);
    }
    return composer->SetLayerMetaData(screenId, layerId, hdiMetaDatas);
}

int32_t HdiDeviceImpl::SetLayerMetaDataSet(uint32_t screenId, uint32_t layerId, GraphicHDRMetadataKey key,
                                           const std::vector<uint8_t> &metaData)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    HDRMetadataKey hdiKey = static_cast<HDRMetadataKey>(key);
    return composer->SetLayerMetaDataSet(screenId, layerId, hdiKey, metaData);
}

std::vector<std::string>& HdiDeviceImpl::GetSupportedLayerPerFrameParameterKey()
{
    std::call_once(layerPerFrameParameterKeyCreateFlag_, [this]() {
        auto composer = g_composer;
        CHECK_FUNC(composer);
        if (composer->GetSupportedLayerPerFrameParameterKey(layerPerFrameParameterKeys_) != 0) {
            HLOGW("get supported layer perframe parameter key failed!");
        }

        return GRAPHIC_DISPLAY_SUCCESS;
    });

    return layerPerFrameParameterKeys_;
}

int32_t HdiDeviceImpl::SetLayerPerFrameParameter(uint32_t devId, uint32_t layerId, const std::string& key,
                                                 const std::vector<int8_t>& value)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetLayerPerFrameParameter(devId, layerId, key, value);
}

int32_t HdiDeviceImpl::SetLayerPerFrameParameterSmq(uint32_t devId, uint32_t layerId, const std::string& key,
    const std::vector<int8_t>& value)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetLayerPerFrameParameterSmq(devId, layerId, key, value);
}

int32_t HdiDeviceImpl::SetDisplayPerFrameParameterSmq(uint32_t devId, const std::string& key,
    const std::vector<int8_t>& value)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayPerFrameParameterSmq(devId, key, value);
}

int32_t HdiDeviceImpl::SetDisplayReadBackSmq(uint32_t screenId, bool disableReadback)
{
    auto composerV6 = g_composer_v6;
    CHECK_FUNC(composerV6);
    return composerV6->SetDisplayReadBackSmq(screenId, disableReadback);
}

int32_t HdiDeviceImpl::SetLayerTunnelHandle(uint32_t screenId, uint32_t layerId, GraphicExtDataHandle *handle)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    if (handle == nullptr) {
        HLOGI("%{public}s: handle is nullptr", __func__);
        return GRAPHIC_DISPLAY_PARAM_ERR;
    }
    return composer->SetLayerTunnelHandle(screenId, layerId, (*(reinterpret_cast<ExtDataHandle *>(handle))));
}

int32_t HdiDeviceImpl::SetTunnelLayerId(uint32_t devId, uint32_t layerId, uint64_t tunnelId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetTunnelLayerId(devId, layerId, tunnelId);
}

int32_t HdiDeviceImpl::SetTunnelLayerProperty(uint32_t devId, uint32_t layerId, uint32_t property)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetTunnelLayerProperty(devId, layerId, property);
}

int32_t HdiDeviceImpl::GetSupportedPresentTimestampType(uint32_t screenId, uint32_t layerId,
                                                        GraphicPresentTimestampType &type)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    PresentTimestampType hdiType = PresentTimestampType::HARDWARE_DISPLAY_PTS_UNSUPPORTED;
    int32_t ret = composer->GetSupportedPresentTimestamp(screenId, layerId, hdiType);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        type = static_cast<GraphicPresentTimestampType>(hdiType);
    }
    return ret;
}

int32_t HdiDeviceImpl::GetPresentTimestamp(uint32_t screenId, uint32_t layerId, GraphicPresentTimestamp &timestamp)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    PresentTimestamp hdiTimestamp = {HARDWARE_DISPLAY_PTS_UNSUPPORTED, 0};
    int32_t ret = composer->GetHwPresentTimestamp(screenId, layerId, hdiTimestamp);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        timestamp.time = hdiTimestamp.time;
        timestamp.type = static_cast<GraphicPresentTimestampType>(hdiTimestamp.type);
    }
    return ret;
}

int32_t HdiDeviceImpl::SetLayerMaskInfo(uint32_t screenId, uint32_t layerId, uint32_t maskInfo)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    MaskInfo info = static_cast<MaskInfo>(maskInfo);
    return composer->SetLayerMaskInfo(screenId, layerId, info);
}

/* set & get device layer info end */
int32_t HdiDeviceImpl::CreateLayer(uint32_t screenId, const GraphicLayerInfo &layerInfo, uint32_t cacheCount,
                                   uint32_t &layerId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    LayerInfo hdiLayerInfo = {
        .width = layerInfo.width,
        .height = layerInfo.height,
        .type = static_cast<Composer::V1_0::LayerType>(layerInfo.type),
        .pixFormat = static_cast<Composer::V1_0::PixelFormat>(layerInfo.pixFormat),
    };
    return composer->CreateLayer(screenId, hdiLayerInfo, cacheCount, layerId);
}

int32_t HdiDeviceImpl::CloseLayer(uint32_t screenId, uint32_t layerId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->DestroyLayer(screenId, layerId);
}

int32_t HdiDeviceImpl::ClearLayerBuffer(uint32_t screenId, uint32_t layerId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->ClearLayerBuffer(screenId, layerId);
}

int32_t HdiDeviceImpl::ClearClientBuffer(uint32_t screenId)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->ClearClientBuffer(screenId);
}

int32_t HdiDeviceImpl::RegHwcEventCallback(const RSHwcEventCallback& callback, void* data)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->RegHwcEventCallback(callback, data);
}

int32_t HdiDeviceImpl::GetDisplayClientTargetProperty(uint32_t screenId, int32_t& pixelFormat, int32_t& dataspace,
    uint32_t& width, uint32_t& height)
{
    auto composerV6 = g_composer_v6;
    if (composerV6 != nullptr) {
        ClientTargetPropertyInfo info{pixelFormat, dataspace, width, height};
        auto ret = composerV6->GetDisplayClientTargetPropertyInfo(screenId, info);
        pixelFormat = info.pixelFormat;
        dataspace = info.dataspace;
        width = info.width;
        height = info.height;
        return ret;
    }
    auto composer = g_composer;
    CHECK_FUNC(composer);
    // width/height out-params not yet provided by the underlying HDI interface; leave them unchanged.
    return composer->GetDisplayClientTargetProperty(screenId, pixelFormat, dataspace);
}

int32_t HdiDeviceImpl::SetTunnelLayerBuffer(uint32_t screenId, uint64_t tunnleId, const BufferHandle* inHandle,
    const int32_t acquireFence)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetTunnelLayerBuffer(screenId, tunnleId, inHandle, acquireFence);
}

int32_t HdiDeviceImpl::CommitTunnelLayer(uint32_t screenId, uint64_t tunnleId, int32_t& releaseFence)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->CommitTunnelLayer(screenId, tunnleId, releaseFence);
}

int32_t HdiDeviceImpl::GetScreenVCPFeature(uint32_t screenId, uint8_t vcpCode,
    uint16_t& currentValue, uint16_t& maximumValue, int32_t& errorCode)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->GetDisplayVCPFeature(screenId, vcpCode, currentValue, maximumValue, errorCode);
}

int32_t HdiDeviceImpl::SetScreenVCPFeature(uint32_t screenId, uint8_t vcpCode, uint16_t currentValue)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    return composer->SetDisplayVCPFeature(screenId, vcpCode, currentValue);
}

int32_t HdiDeviceImpl::GetLayerSolidFilledColor(uint32_t screenId, uint32_t layerId, uint32_t& solidFilledColor)
{
    auto composer = g_composer;
    CHECK_FUNC(composer);
    solidFilledColor = 0;
    LayerColor layerColor;
    auto ret = composer->GetLayerColor(screenId, layerId, layerColor);
    if (ret == GRAPHIC_DISPLAY_SUCCESS) {
        solidFilledColor = (layerColor.a << 24) | (layerColor.r << 16) | (layerColor.g << 8) | layerColor.b;
    }
    return ret;
}
} // namespace Rosen
} // namespace OHOS
