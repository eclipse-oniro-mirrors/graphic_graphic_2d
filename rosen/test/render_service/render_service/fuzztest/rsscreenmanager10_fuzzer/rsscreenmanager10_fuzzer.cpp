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

#include "rsscreenmanager10_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <string>
#include <vector>

#include "screen_manager/rs_screen.h"
#include "screen_manager/rs_screen_manager.h"
#include "screen_manager/screen_types.h"
#include "screen_manager/rs_virtual_screen_option.h"

namespace OHOS {
namespace Rosen {

sptr<RSScreenManager> g_screenManager;
std::shared_ptr<RSScreen> g_virtualScreen;

namespace {
constexpr uint8_t DO_GET_DEFAULT_SCREEN_ID = 0;
constexpr uint8_t DO_GET_DEFAULT_SCREEN_ID_AFTER_VSCREEN = 1;
constexpr uint8_t DO_GET_DEFAULT_SCREEN_ID_MULTI = 2;
constexpr uint8_t DO_GET_ACTIVE_SCREEN_ID = 3;
constexpr uint8_t DO_GET_ACTIVE_SCREEN_ID_AFTER_VSCREEN = 4;
constexpr uint8_t DO_GET_ALL_SCREEN_IDS = 5;
constexpr uint8_t DO_GET_ALL_SCREEN_IDS_AFTER_VSCREEN = 6;
constexpr uint8_t DO_GET_MAIN_SCREEN_ID = 7;
constexpr uint8_t DO_GET_MAIN_SCREEN_ID_AFTER_VSCREEN = 8;
constexpr uint8_t DO_MARK_POWER_OFF_NEED_PROCESS_ONE_FRAME = 9;
constexpr uint8_t DO_MARK_POWER_OFF_NEED_PROCESS_ONE_FRAME_MULTI = 10;
constexpr uint8_t DO_GET_CURRENT_VIRTUAL_SCREEN_NUM = 11;
constexpr uint8_t DO_GET_CURRENT_VIRTUAL_SCREEN_NUM_AFTER_VSCREEN = 12;
constexpr uint8_t DO_SET_POST_PROCESSING_SHADER = 13;
constexpr uint8_t DO_SET_POST_PROCESSING_SHADER_EMPTY = 14;
constexpr uint8_t DO_SET_POST_PROCESSING_SHADER_LARGE = 15;
constexpr uint8_t DO_SET_POST_PROCESSING_SHADER_EXISTING = 16;
constexpr uint8_t DO_SET_SKIP_COLOR_SPACE_CONVERSION = 17;
constexpr uint8_t DO_SET_SKIP_COLOR_SPACE_CONVERSION_EXISTING = 18;
constexpr uint8_t DO_SET_SKIP_COLOR_SPACE_CONVERSION_INVALID = 19;
constexpr uint8_t DO_GET_IS_FOLD_SCREEN_FLAG = 20;
constexpr uint8_t DO_GET_IS_FOLD_SCREEN_FLAG_AFTER_FOLD_UPDATE = 21;
constexpr uint8_t DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL = 22;
constexpr uint8_t DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL_EMPTY = 23;
constexpr uint8_t DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL_LARGE = 24;
constexpr uint8_t DO_SEQUENCE_CREATE_AND_QUERY = 25;
constexpr uint8_t DO_SEQUENCE_POWER_AND_MARK_OFF = 28;
constexpr uint8_t DO_SEQUENCE_VSCREEN_LIFECYCLE = 29;
constexpr uint8_t DO_SEQUENCE_POST_PROCESSING_AND_SKIP = 30;
constexpr uint8_t DO_SEQUENCE_MULTIPLE_QUERIES = 31;
constexpr uint8_t DO_SEQUENCE_FOLD_SCREEN_SCENARIO = 32;
constexpr uint8_t DO_SEQUENCE_BACKLIGHT_AND_MARK_OFF = 33;
constexpr uint8_t DO_SEQUENCE_VSCREEN_AND_SECURITY_EXEMPT = 34;
constexpr uint8_t DO_SET_POST_PROCESSING_SHADER_INVALID = 35;
constexpr uint8_t DO_SET_SKIP_COLOR_SPACE_CONVERSION_TOGGLE = 36;
constexpr uint8_t DO_GET_DEFAULT_SCREEN_ID_WITH_EXISTING = 37;
constexpr uint8_t DO_GET_ACTIVE_SCREEN_ID_WITH_EXISTING = 38;
constexpr uint8_t DO_GET_ALL_SCREEN_IDS_WITH_MULTI_VSCREEN = 39;
constexpr uint8_t DO_GET_MAIN_SCREEN_ID_WITH_EXISTING = 40;
constexpr uint8_t DO_SEQUENCE_VSCREEN_CREATE_REMOVE_REPEAT = 41;
constexpr uint8_t DO_SEQUENCE_POWER_STATUS_CYCLE = 42;
constexpr uint8_t DO_SEQUENCE_POST_PROCESSING_MULTI_SCREEN = 43;
constexpr uint8_t DO_SEQUENCE_SKIP_COLOR_SPACE_MULTI = 44;
constexpr uint8_t DO_SEQUENCE_FOLD_SCREEN_MULTI_UPDATE = 45;
constexpr uint8_t DO_SEQUENCE_BACKLIGHT_MULTI_SCREEN = 46;
constexpr uint8_t DO_SEQUENCE_SECURITY_EXEMPT_MULTI_SCREEN = 47;
constexpr uint8_t DO_SEQUENCE_QUERY_AND_POST_PROCESSING = 48;
constexpr uint8_t DO_SEQUENCE_VSCREEN_AND_FOLD = 49;
constexpr uint8_t DO_SEQUENCE_MARK_OFF_AND_QUERY = 50;
constexpr uint8_t DO_SEQUENCE_SKIP_AND_POST_PROCESSING_EXISTING = 51;
constexpr uint8_t DO_SEQUENCE_CREATE_MULTI_VSCREEN = 52;
constexpr uint8_t DO_SEQUENCE_MIXED_OPERATIONS = 53;
constexpr uint8_t DO_SEQUENCE_VSCREEN_AND_SKIP_COLOR_SPACE = 54;
constexpr uint8_t DO_SEQUENCE_QUERY_AND_SKIP_COLOR_SPACE = 55;
constexpr uint8_t DO_SEQUENCE_BACKLIGHT_AND_POWER_STATUS = 56;
constexpr uint8_t TARGET_SIZE = 57;

constexpr uint8_t MAX_FUZZ_LIST_SIZE = 8;
constexpr uint8_t MAX_FUZZ_MULTI_CALL = 8;
constexpr uint8_t SCREEN_POWER_STATUS_SIZE = 11;
constexpr uint32_t FUZZ_SCREEN_ID_RANGE_MAX = 255;
constexpr uint32_t FUZZ_VSCREEN_DEFAULT_DIMENSION = 100;
constexpr uint32_t FUZZ_VSCREEN_NAME_MAX_LEN = 32;
constexpr uint32_t FUZZ_POST_PROCESSING_MAX_SIZE = 256;
constexpr uint32_t FUZZ_BACKLIGHT_LEVEL_MAX = 255;

ScreenId FuzzConsumeScreenId(FuzzedDataProvider& fdp)
{
    bool useInvalidId = fdp.ConsumeBool();
    if (useInvalidId) {
        return INVALID_SCREEN_ID;
    }
    return fdp.ConsumeIntegral<ScreenId>();
}

ScreenId FuzzConsumeScreenIdInRange(FuzzedDataProvider& fdp)
{
    bool useInvalidId = fdp.ConsumeBool();
    if (useInvalidId) {
        return INVALID_SCREEN_ID;
    }
    return fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
}

ScreenId CreateFuzzVirtualScreen(const std::string& name, uint32_t width, uint32_t height,
    const sptr<Surface>& surface, ScreenId associatedScreenId, int32_t flags,
    const std::vector<NodeId>& whiteList)
{
    RSVirtualScreenOption option;
    option.name = name;
    option.width = width;
    option.height = height;
    option.surface = surface;
    option.associatedScreenId = associatedScreenId;
    option.flags = flags;
    option.whiteList = whiteList;
    int32_t errCode = StatusCode::SUCCESS;
    return g_screenManager->CreateVirtualScreen(option, errCode);
}

ScreenId CreateSimpleFuzzVirtualScreen(FuzzedDataProvider& fdp)
{
    std::string name = fdp.ConsumeRandomLengthString(FUZZ_VSCREEN_NAME_MAX_LEN);
    uint32_t width = fdp.ConsumeIntegralInRange<uint32_t>(1, FUZZ_VSCREEN_DEFAULT_DIMENSION);
    uint32_t height = fdp.ConsumeIntegralInRange<uint32_t>(1, FUZZ_VSCREEN_DEFAULT_DIMENSION);
    sptr<Surface> surface;
    ScreenId associatedScreenId = fdp.ConsumeIntegral<ScreenId>();
    int32_t flags = fdp.ConsumeIntegral<int32_t>();
    return CreateFuzzVirtualScreen(name, width, height, surface, associatedScreenId, flags, {});
}

std::vector<uint8_t> FuzzConsumeByteVector(FuzzedDataProvider& fdp, uint32_t maxSize)
{
    uint32_t count = fdp.ConsumeIntegralInRange<uint32_t>(0, maxSize);
    std::vector<uint8_t> data;
    for (uint32_t i = 0; i < count; i++) {
        data.push_back(fdp.ConsumeIntegral<uint8_t>());
    }
    return data;
}

std::vector<uint64_t> FuzzConsumeNodeIdVector(FuzzedDataProvider& fdp, uint8_t maxSize)
{
    uint8_t count = fdp.ConsumeIntegral<uint8_t>() % maxSize;
    std::vector<uint64_t> ids;
    for (uint8_t i = 0; i < count; i++) {
        ids.push_back(fdp.ConsumeIntegral<uint64_t>());
    }
    return ids;
}

void InjectExistingScreen(ScreenId id)
{
    g_screenManager->screens_[id] = g_virtualScreen;
}

void RemoveInjectedScreen(ScreenId id)
{
    g_screenManager->screens_[id] = nullptr;
}

void DoGetDefaultScreenId(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
}

void DoGetDefaultScreenIdAfterVScreen(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoGetDefaultScreenIdMulti(FuzzedDataProvider& fdp)
{
    uint8_t callCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < callCount; i++) {
        ScreenId defaultId = g_screenManager->GetDefaultScreenId();
        (void)defaultId;
    }
}

void DoGetActiveScreenId(FuzzedDataProvider& fdp)
{
    fdp.ConsumeIntegral<uint8_t>();
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
}

void DoGetActiveScreenIdAfterVScreen(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoGetAllScreenIds(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
}

void DoGetAllScreenIdsAfterVScreen(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoGetMainScreenId(FuzzedDataProvider& fdp)
{
    fdp.ConsumeIntegral<uint16_t>();
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
}

void DoGetMainScreenIdAfterVScreen(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoMarkPowerOffNeedProcessOneFrame(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
}

void DoMarkPowerOffNeedProcessOneFrameMulti(FuzzedDataProvider& fdp)
{
    uint8_t callCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < callCount; i++) {
        g_screenManager->MarkPowerOffNeedProcessOneFrame();
    }
}

void DoGetCurrentVirtualScreenNum(FuzzedDataProvider& fdp)
{
    fdp.ConsumeIntegral<uint8_t>();
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
}

void DoGetCurrentVirtualScreenNumAfterVScreen(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    uint32_t numBefore = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numBefore;
    g_screenManager->RemoveVirtualScreen(vScreenId);
    uint32_t numAfter = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numAfter;
}

void DoSetPostProcessingShader(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenId(fdp);
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
}

void DoSetPostProcessingShaderEmpty(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    std::vector<uint8_t> param;
    g_screenManager->SetPostProcessingShader(id, param);
}

void DoSetPostProcessingShaderLarge(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    std::vector<uint8_t> param;
    uint32_t count = fdp.ConsumeIntegralInRange<uint32_t>(1, FUZZ_POST_PROCESSING_MAX_SIZE);
    for (uint32_t i = 0; i < count; i++) {
        param.push_back(fdp.ConsumeIntegral<uint8_t>());
    }
    g_screenManager->SetPostProcessingShader(id, param);
}

void DoSetPostProcessingShaderExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
    RemoveInjectedScreen(id);
}

void DoSetSkipColorSpaceConversion(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenId(fdp);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
}

void DoSetSkipColorSpaceConversionExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
    RemoveInjectedScreen(id);
}

void DoSetSkipColorSpaceConversionInvalid(FuzzedDataProvider& fdp)
{
    fdp.ConsumeIntegral<uint8_t>();
    ScreenId id = INVALID_SCREEN_ID;
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
}

void DoGetIsFoldScreenFlag(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
}

void DoGetIsFoldScreenFlagAfterFoldUpdate(FuzzedDataProvider& fdp)
{
    ScreenId screenId = fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
    bool connected = fdp.ConsumeBool();
    g_screenManager->UpdateFoldScreenConnectStatusLocked(screenId, connected);
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
}

void DoSetVirtualScreenSecurityExemptionExemptAll(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenId(fdp);
    std::vector<uint64_t> exemptionList = FuzzConsumeNodeIdVector(fdp, MAX_FUZZ_LIST_SIZE);
    g_screenManager->SetVirtualScreenSecurityExemptionList(id, exemptionList, true);
}

void DoSetVirtualScreenSecurityExemptionExemptAllEmpty(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    std::vector<uint64_t> exemptionList;
    g_screenManager->SetVirtualScreenSecurityExemptionList(id, exemptionList, true);
}

void DoSetVirtualScreenSecurityExemptionExemptAllLarge(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    std::vector<uint64_t> exemptionList;
    uint8_t count = MAX_FUZZ_LIST_SIZE;
    for (uint8_t i = 0; i < count; i++) {
        exemptionList.push_back(fdp.ConsumeIntegral<uint64_t>());
    }
    g_screenManager->SetVirtualScreenSecurityExemptionList(id, exemptionList, true);
}

void DoSequenceCreateAndQuery(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    g_screenManager->RemoveVirtualScreen(vScreenId);
    uint32_t numAfter = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numAfter;
}

void DoSequencePowerAndMarkOff(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    ScreenPowerStatus status = static_cast<ScreenPowerStatus>(
        fdp.ConsumeIntegral<uint8_t>() % SCREEN_POWER_STATUS_SIZE);
    g_screenManager->SetScreenPowerStatus(id, status);
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
    ScreenPowerStatus retrievedStatus = g_screenManager->GetScreenPowerStatus(id);
    (void)retrievedStatus;
}

void DoSequenceVScreenLifecycle(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    uint32_t numBefore = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numBefore;
    uint32_t width = fdp.ConsumeIntegralInRange<uint32_t>(1, FUZZ_VSCREEN_DEFAULT_DIMENSION);
    uint32_t height = fdp.ConsumeIntegralInRange<uint32_t>(1, FUZZ_VSCREEN_DEFAULT_DIMENSION);
    g_screenManager->ResizeVirtualScreen(vScreenId, width, height);
    g_screenManager->SetVirtualScreenResolution(vScreenId, width, height);
    uint32_t numMid = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numMid;
    g_screenManager->RemoveVirtualScreen(vScreenId);
    uint32_t numAfter = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numAfter;
}

void DoSequencePostProcessingAndSkip(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenId(fdp);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
    bool skipSecond = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skipSecond);
}

void DoSequenceMultipleQueries(FuzzedDataProvider& fdp)
{
    fdp.ConsumeBool();
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
}

void DoSequenceFoldScreenScenario(FuzzedDataProvider& fdp)
{
    ScreenId screenId = fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
    bool connected = fdp.ConsumeBool();
    g_screenManager->UpdateFoldScreenConnectStatusLocked(screenId, connected);
    bool isFoldBefore = g_screenManager->GetIsFoldScreenFlag();
    (void)isFoldBefore;
    ScreenId screenId2 = fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
    bool connected2 = fdp.ConsumeBool();
    g_screenManager->UpdateFoldScreenConnectStatusLocked(screenId2, connected2);
    bool isFoldAfter = g_screenManager->GetIsFoldScreenFlag();
    (void)isFoldAfter;
}

void DoSequenceBacklightAndMarkOff(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    uint32_t level = fdp.ConsumeIntegralInRange<uint32_t>(0, FUZZ_BACKLIGHT_LEVEL_MAX);
    g_screenManager->SetScreenBacklight(RsScreenBrightnessData(id, level));
    int32_t retrievedLevel = g_screenManager->GetScreenBacklight(id);
    (void)retrievedLevel;
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
    ScreenId id2 = FuzzConsumeScreenIdInRange(fdp);
    uint32_t level2 = fdp.ConsumeIntegralInRange<uint32_t>(0, FUZZ_BACKLIGHT_LEVEL_MAX);
    g_screenManager->SetScreenBacklight(RsScreenBrightnessData(id2, level2));
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
}

void DoSequenceVScreenAndSecurityExempt(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    std::vector<uint64_t> exemptionList = FuzzConsumeNodeIdVector(fdp, MAX_FUZZ_LIST_SIZE);
    g_screenManager->SetVirtualScreenSecurityExemptionList(vScreenId, exemptionList, true);
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(vScreenId, param);
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoSetPostProcessingShaderInvalid(FuzzedDataProvider& fdp)
{
    fdp.ConsumeIntegral<uint8_t>();
    ScreenId id = INVALID_SCREEN_ID;
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
}

void DoSetSkipColorSpaceConversionToggle(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenId(fdp);
    uint8_t toggleCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < toggleCount; i++) {
        bool skip = fdp.ConsumeBool();
        g_screenManager->SetSkipColorSpaceConversion(id, skip);
    }
}

void DoGetDefaultScreenIdWithExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    RemoveInjectedScreen(id);
}

void DoGetActiveScreenIdWithExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
    RemoveInjectedScreen(id);
}

void DoGetAllScreenIdsWithMultiVScreen(FuzzedDataProvider& fdp)
{
    uint8_t vScreenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    std::vector<ScreenId> vScreenIds;
    for (uint8_t i = 0; i < vScreenCount; i++) {
        ScreenId vId = CreateSimpleFuzzVirtualScreen(fdp);
        vScreenIds.push_back(vId);
    }
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
    for (ScreenId vId : vScreenIds) {
        g_screenManager->RemoveVirtualScreen(vId);
    }
}

void DoGetMainScreenIdWithExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    bool isMainScreen = fdp.ConsumeBool();
    g_screenManager->SetAsMainScreen(id, isMainScreen);
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
    RemoveInjectedScreen(id);
}

void DoSequenceVScreenCreateRemoveRepeat(FuzzedDataProvider& fdp)
{
    uint8_t repeatCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < repeatCount; i++) {
        ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
        uint32_t numBefore = g_screenManager->GetCurrentVirtualScreenNum();
        (void)numBefore;
        g_screenManager->RemoveVirtualScreen(vScreenId);
        uint32_t numAfter = g_screenManager->GetCurrentVirtualScreenNum();
        (void)numAfter;
    }
}

void DoSequencePowerStatusCycle(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    uint8_t cycleCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < cycleCount; i++) {
        ScreenPowerStatus status = static_cast<ScreenPowerStatus>(
            fdp.ConsumeIntegral<uint8_t>() % SCREEN_POWER_STATUS_SIZE);
        g_screenManager->SetScreenPowerStatus(id, status);
        g_screenManager->MarkPowerOffNeedProcessOneFrame();
    }
    ScreenPowerStatus finalStatus = g_screenManager->GetScreenPowerStatus(id);
    (void)finalStatus;
}

void DoSequencePostProcessingMultiScreen(FuzzedDataProvider& fdp)
{
    uint8_t screenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < screenCount; i++) {
        ScreenId id = FuzzConsumeScreenId(fdp);
        std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
        g_screenManager->SetPostProcessingShader(id, param);
    }
}

void DoSequenceSkipColorSpaceMulti(FuzzedDataProvider& fdp)
{
    uint8_t screenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < screenCount; i++) {
        ScreenId id = FuzzConsumeScreenId(fdp);
        bool skip = fdp.ConsumeBool();
        g_screenManager->SetSkipColorSpaceConversion(id, skip);
    }
}

void DoSequenceFoldScreenMultiUpdate(FuzzedDataProvider& fdp)
{
    uint8_t updateCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < updateCount; i++) {
        ScreenId screenId = fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
        bool connected = fdp.ConsumeBool();
        g_screenManager->UpdateFoldScreenConnectStatusLocked(screenId, connected);
    }
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
}

void DoSequenceBacklightMultiScreen(FuzzedDataProvider& fdp)
{
    uint8_t screenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < screenCount; i++) {
        ScreenId id = FuzzConsumeScreenIdInRange(fdp);
        uint32_t level = fdp.ConsumeIntegralInRange<uint32_t>(0, FUZZ_BACKLIGHT_LEVEL_MAX);
        g_screenManager->SetScreenBacklight(RsScreenBrightnessData(id, level));
    }
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
}

void DoSequenceSecurityExemptMultiScreen(FuzzedDataProvider& fdp)
{
    uint8_t screenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < screenCount; i++) {
        ScreenId id = FuzzConsumeScreenId(fdp);
        std::vector<uint64_t> exemptionList = FuzzConsumeNodeIdVector(fdp, MAX_FUZZ_LIST_SIZE);
        g_screenManager->SetVirtualScreenSecurityExemptionList(id, exemptionList, true);
    }
}

void DoSequenceQueryAndPostProcessing(FuzzedDataProvider& fdp)
{
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    for (ScreenId id : screenIds) {
        std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
        g_screenManager->SetPostProcessingShader(id, param);
    }
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(defaultId, param);
}

void DoSequenceVScreenAndFold(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    ScreenId foldScreenId = fdp.ConsumeIntegralInRange<ScreenId>(0, FUZZ_SCREEN_ID_RANGE_MAX);
    bool connected = fdp.ConsumeBool();
    g_screenManager->UpdateFoldScreenConnectStatusLocked(foldScreenId, connected);
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoSequenceMarkOffAndQuery(FuzzedDataProvider& fdp)
{
    uint8_t markCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    for (uint8_t i = 0; i < markCount; i++) {
        g_screenManager->MarkPowerOffNeedProcessOneFrame();
    }
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
}

void DoSequenceSkipAndPostProcessingExisting(FuzzedDataProvider& fdp)
{
    ScreenId id = fdp.ConsumeIntegral<ScreenId>();
    InjectExistingScreen(id);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
    bool skipSecond = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skipSecond);
    RemoveInjectedScreen(id);
}

void DoSequenceCreateMultiVScreen(FuzzedDataProvider& fdp)
{
    uint8_t vScreenCount = fdp.ConsumeIntegral<uint8_t>() % MAX_FUZZ_MULTI_CALL;
    std::vector<ScreenId> vScreenIds;
    for (uint8_t i = 0; i < vScreenCount; i++) {
        ScreenId vId = CreateSimpleFuzzVirtualScreen(fdp);
        vScreenIds.push_back(vId);
    }
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
    for (ScreenId vId : vScreenIds) {
        g_screenManager->RemoveVirtualScreen(vId);
    }
    uint32_t numAfter = g_screenManager->GetCurrentVirtualScreenNum();
    (void)numAfter;
}

void DoSequenceMixedOperations(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(id, skip);
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    ScreenId activeId = g_screenManager->GetActiveScreenId();
    (void)activeId;
    bool isFold = g_screenManager->GetIsFoldScreenFlag();
    (void)isFold;
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(id, param);
    ScreenId mainId = g_screenManager->GetMainScreenId();
    (void)mainId;
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    (void)screenIds;
}

void DoSequenceVScreenAndSkipColorSpace(FuzzedDataProvider& fdp)
{
    ScreenId vScreenId = CreateSimpleFuzzVirtualScreen(fdp);
    bool skip = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(vScreenId, skip);
    uint32_t num = g_screenManager->GetCurrentVirtualScreenNum();
    (void)num;
    std::vector<uint8_t> param = FuzzConsumeByteVector(fdp, FUZZ_POST_PROCESSING_MAX_SIZE);
    g_screenManager->SetPostProcessingShader(vScreenId, param);
    bool skipSecond = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(vScreenId, skipSecond);
    g_screenManager->RemoveVirtualScreen(vScreenId);
}

void DoSequenceQueryAndSkipColorSpace(FuzzedDataProvider& fdp)
{
    std::vector<ScreenId> screenIds = g_screenManager->GetAllScreenIds();
    for (ScreenId id : screenIds) {
        bool skip = fdp.ConsumeBool();
        g_screenManager->SetSkipColorSpaceConversion(id, skip);
    }
    ScreenId defaultId = g_screenManager->GetDefaultScreenId();
    (void)defaultId;
    bool skipDefault = fdp.ConsumeBool();
    g_screenManager->SetSkipColorSpaceConversion(defaultId, skipDefault);
}

void DoSequenceBacklightAndPowerStatus(FuzzedDataProvider& fdp)
{
    ScreenId id = FuzzConsumeScreenIdInRange(fdp);
    uint32_t level = fdp.ConsumeIntegralInRange<uint32_t>(0, FUZZ_BACKLIGHT_LEVEL_MAX);
    g_screenManager->SetScreenBacklight(RsScreenBrightnessData(id, level));
    ScreenPowerStatus status = static_cast<ScreenPowerStatus>(
        fdp.ConsumeIntegral<uint8_t>() % SCREEN_POWER_STATUS_SIZE);
    g_screenManager->SetScreenPowerStatus(id, status);
    g_screenManager->MarkPowerOffNeedProcessOneFrame();
    int32_t retrievedLevel = g_screenManager->GetScreenBacklight(id);
    (void)retrievedLevel;
    ScreenPowerStatus retrievedStatus = g_screenManager->GetScreenPowerStatus(id);
    (void)retrievedStatus;
}

} // namespace

} // namespace Rosen
} // namespace OHOS

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    OHOS::Rosen::g_screenManager = OHOS::sptr<OHOS::Rosen::RSScreenManager>::MakeSptr();
    if (!OHOS::Rosen::g_screenManager) {
        return -1;
    }
    auto runner = OHOS::AppExecFwk::EventRunner::Create(false);
    auto handler = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
    OHOS::Rosen::g_screenManager->Init(handler);

    OHOS::Rosen::VirtualScreenConfigs configs;
    OHOS::Rosen::g_virtualScreen = std::make_shared<OHOS::Rosen::RSScreen>(configs);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return -1;
    }
    if (!OHOS::Rosen::g_screenManager) {
        return -1;
    }

    FuzzedDataProvider fdp(data, size);

    uint8_t tarPos = fdp.ConsumeIntegral<uint8_t>() % OHOS::Rosen::TARGET_SIZE;
    switch (tarPos) {
        case OHOS::Rosen::DO_GET_DEFAULT_SCREEN_ID:
            OHOS::Rosen::DoGetDefaultScreenId(fdp);
            break;
        case OHOS::Rosen::DO_GET_DEFAULT_SCREEN_ID_AFTER_VSCREEN:
            OHOS::Rosen::DoGetDefaultScreenIdAfterVScreen(fdp);
            break;
        case OHOS::Rosen::DO_GET_DEFAULT_SCREEN_ID_MULTI:
            OHOS::Rosen::DoGetDefaultScreenIdMulti(fdp);
            break;
        case OHOS::Rosen::DO_GET_ACTIVE_SCREEN_ID:
            OHOS::Rosen::DoGetActiveScreenId(fdp);
            break;
        case OHOS::Rosen::DO_GET_ACTIVE_SCREEN_ID_AFTER_VSCREEN:
            OHOS::Rosen::DoGetActiveScreenIdAfterVScreen(fdp);
            break;
        case OHOS::Rosen::DO_GET_ALL_SCREEN_IDS:
            OHOS::Rosen::DoGetAllScreenIds(fdp);
            break;
        case OHOS::Rosen::DO_GET_ALL_SCREEN_IDS_AFTER_VSCREEN:
            OHOS::Rosen::DoGetAllScreenIdsAfterVScreen(fdp);
            break;
        case OHOS::Rosen::DO_GET_MAIN_SCREEN_ID:
            OHOS::Rosen::DoGetMainScreenId(fdp);
            break;
        case OHOS::Rosen::DO_GET_MAIN_SCREEN_ID_AFTER_VSCREEN:
            OHOS::Rosen::DoGetMainScreenIdAfterVScreen(fdp);
            break;
        case OHOS::Rosen::DO_MARK_POWER_OFF_NEED_PROCESS_ONE_FRAME:
            OHOS::Rosen::DoMarkPowerOffNeedProcessOneFrame(fdp);
            break;
        case OHOS::Rosen::DO_MARK_POWER_OFF_NEED_PROCESS_ONE_FRAME_MULTI:
            OHOS::Rosen::DoMarkPowerOffNeedProcessOneFrameMulti(fdp);
            break;
        case OHOS::Rosen::DO_GET_CURRENT_VIRTUAL_SCREEN_NUM:
            OHOS::Rosen::DoGetCurrentVirtualScreenNum(fdp);
            break;
        case OHOS::Rosen::DO_GET_CURRENT_VIRTUAL_SCREEN_NUM_AFTER_VSCREEN:
            OHOS::Rosen::DoGetCurrentVirtualScreenNumAfterVScreen(fdp);
            break;
        case OHOS::Rosen::DO_SET_POST_PROCESSING_SHADER:
            OHOS::Rosen::DoSetPostProcessingShader(fdp);
            break;
        case OHOS::Rosen::DO_SET_POST_PROCESSING_SHADER_EMPTY:
            OHOS::Rosen::DoSetPostProcessingShaderEmpty(fdp);
            break;
        case OHOS::Rosen::DO_SET_POST_PROCESSING_SHADER_LARGE:
            OHOS::Rosen::DoSetPostProcessingShaderLarge(fdp);
            break;
        case OHOS::Rosen::DO_SET_POST_PROCESSING_SHADER_EXISTING:
            OHOS::Rosen::DoSetPostProcessingShaderExisting(fdp);
            break;
        case OHOS::Rosen::DO_SET_SKIP_COLOR_SPACE_CONVERSION:
            OHOS::Rosen::DoSetSkipColorSpaceConversion(fdp);
            break;
        case OHOS::Rosen::DO_SET_SKIP_COLOR_SPACE_CONVERSION_EXISTING:
            OHOS::Rosen::DoSetSkipColorSpaceConversionExisting(fdp);
            break;
        case OHOS::Rosen::DO_SET_SKIP_COLOR_SPACE_CONVERSION_INVALID:
            OHOS::Rosen::DoSetSkipColorSpaceConversionInvalid(fdp);
            break;
        case OHOS::Rosen::DO_GET_IS_FOLD_SCREEN_FLAG:
            OHOS::Rosen::DoGetIsFoldScreenFlag(fdp);
            break;
        case OHOS::Rosen::DO_GET_IS_FOLD_SCREEN_FLAG_AFTER_FOLD_UPDATE:
            OHOS::Rosen::DoGetIsFoldScreenFlagAfterFoldUpdate(fdp);
            break;
        case OHOS::Rosen::DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL:
            OHOS::Rosen::DoSetVirtualScreenSecurityExemptionExemptAll(fdp);
            break;
        case OHOS::Rosen::DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL_EMPTY:
            OHOS::Rosen::DoSetVirtualScreenSecurityExemptionExemptAllEmpty(fdp);
            break;
        case OHOS::Rosen::DO_SET_VIRTUAL_SCREEN_SECURITY_EXEMPTION_EXEMPT_ALL_LARGE:
            OHOS::Rosen::DoSetVirtualScreenSecurityExemptionExemptAllLarge(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_CREATE_AND_QUERY:
            OHOS::Rosen::DoSequenceCreateAndQuery(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_POWER_AND_MARK_OFF:
            OHOS::Rosen::DoSequencePowerAndMarkOff(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_VSCREEN_LIFECYCLE:
            OHOS::Rosen::DoSequenceVScreenLifecycle(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_POST_PROCESSING_AND_SKIP:
            OHOS::Rosen::DoSequencePostProcessingAndSkip(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_MULTIPLE_QUERIES:
            OHOS::Rosen::DoSequenceMultipleQueries(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_FOLD_SCREEN_SCENARIO:
            OHOS::Rosen::DoSequenceFoldScreenScenario(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_BACKLIGHT_AND_MARK_OFF:
            OHOS::Rosen::DoSequenceBacklightAndMarkOff(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_VSCREEN_AND_SECURITY_EXEMPT:
            OHOS::Rosen::DoSequenceVScreenAndSecurityExempt(fdp);
            break;
        case OHOS::Rosen::DO_SET_POST_PROCESSING_SHADER_INVALID:
            OHOS::Rosen::DoSetPostProcessingShaderInvalid(fdp);
            break;
        case OHOS::Rosen::DO_SET_SKIP_COLOR_SPACE_CONVERSION_TOGGLE:
            OHOS::Rosen::DoSetSkipColorSpaceConversionToggle(fdp);
            break;
        case OHOS::Rosen::DO_GET_DEFAULT_SCREEN_ID_WITH_EXISTING:
            OHOS::Rosen::DoGetDefaultScreenIdWithExisting(fdp);
            break;
        case OHOS::Rosen::DO_GET_ACTIVE_SCREEN_ID_WITH_EXISTING:
            OHOS::Rosen::DoGetActiveScreenIdWithExisting(fdp);
            break;
        case OHOS::Rosen::DO_GET_ALL_SCREEN_IDS_WITH_MULTI_VSCREEN:
            OHOS::Rosen::DoGetAllScreenIdsWithMultiVScreen(fdp);
            break;
        case OHOS::Rosen::DO_GET_MAIN_SCREEN_ID_WITH_EXISTING:
            OHOS::Rosen::DoGetMainScreenIdWithExisting(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_VSCREEN_CREATE_REMOVE_REPEAT:
            OHOS::Rosen::DoSequenceVScreenCreateRemoveRepeat(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_POWER_STATUS_CYCLE:
            OHOS::Rosen::DoSequencePowerStatusCycle(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_POST_PROCESSING_MULTI_SCREEN:
            OHOS::Rosen::DoSequencePostProcessingMultiScreen(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_SKIP_COLOR_SPACE_MULTI:
            OHOS::Rosen::DoSequenceSkipColorSpaceMulti(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_FOLD_SCREEN_MULTI_UPDATE:
            OHOS::Rosen::DoSequenceFoldScreenMultiUpdate(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_BACKLIGHT_MULTI_SCREEN:
            OHOS::Rosen::DoSequenceBacklightMultiScreen(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_SECURITY_EXEMPT_MULTI_SCREEN:
            OHOS::Rosen::DoSequenceSecurityExemptMultiScreen(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_QUERY_AND_POST_PROCESSING:
            OHOS::Rosen::DoSequenceQueryAndPostProcessing(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_VSCREEN_AND_FOLD:
            OHOS::Rosen::DoSequenceVScreenAndFold(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_MARK_OFF_AND_QUERY:
            OHOS::Rosen::DoSequenceMarkOffAndQuery(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_SKIP_AND_POST_PROCESSING_EXISTING:
            OHOS::Rosen::DoSequenceSkipAndPostProcessingExisting(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_CREATE_MULTI_VSCREEN:
            OHOS::Rosen::DoSequenceCreateMultiVScreen(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_MIXED_OPERATIONS:
            OHOS::Rosen::DoSequenceMixedOperations(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_VSCREEN_AND_SKIP_COLOR_SPACE:
            OHOS::Rosen::DoSequenceVScreenAndSkipColorSpace(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_QUERY_AND_SKIP_COLOR_SPACE:
            OHOS::Rosen::DoSequenceQueryAndSkipColorSpace(fdp);
            break;
        case OHOS::Rosen::DO_SEQUENCE_BACKLIGHT_AND_POWER_STATUS:
            OHOS::Rosen::DoSequenceBacklightAndPowerStatus(fdp);
            break;
        default:
            return -1;
    }
    return 0;
}
