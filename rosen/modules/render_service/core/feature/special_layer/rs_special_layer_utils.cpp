/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#include "rs_special_layer_utils.h"

#include <algorithm>
#include <sstream>

#include "common/rs_common_def.h"
#include "common/rs_special_layer_manager.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/render_thread/rs_uni_render_virtual_processor.h"
#include "platform/common/rs_log.h"
#include "system/rs_system_parameters.h"

namespace OHOS {
namespace Rosen {
using GetFunc = std::function<std::unordered_set<NodeId>(const RSScreenProperty&)>;
namespace {
const std::map<ScreenPropertyType, SpecialLayerType> SCREEN_SPECIAL_LAYER_PROPERTY = {
    {ScreenPropertyType::ENABLE_SKIP_WINDOW, SpecialLayerType::IS_BLACK_LIST},
    {ScreenPropertyType::BLACK_LIST, SpecialLayerType::IS_BLACK_LIST},
    {ScreenPropertyType::WHITE_LIST, SpecialLayerType::IS_WHITE_LIST}
};
const GetFunc GET_WHITE_LIST = [](const auto& screenProperty) { return screenProperty.GetWhiteList(); };
const std::map<SpecialLayerType, GetFunc> GET_SCREEN_SPECIAL_LAYER = {
    {SpecialLayerType::IS_BLACK_LIST, RSSpecialLayerUtils::GetMergeBlackListInMainThread},
    {SpecialLayerType::IS_WHITE_LIST, GET_WHITE_LIST}
};
// Same either/or as RSScreenRenderNode::SyncEffectiveWhiteList: a record screen reads the snapshot
// of its single display, any other screen reads the screen property white list.
bool HasEffectiveWhiteList(const RSLogicalDisplayRenderParams& displayParams, const RSScreenRenderParams& screenParams)
{
    if (screenParams.HasWindowRecordDisplay()) {
        return !displayParams.GetRecordWhiteListIds().empty();
    }
    return !screenParams.GetScreenProperty().GetWhiteList().empty();
}
}
void RSSpecialLayerUtils::CheckSpecialLayerIntersectMirrorDisplay(const RSLogicalDisplayRenderNode& mirrorNode,
    RSLogicalDisplayRenderNode& sourceNode)
{
    // Use screen AbsDrawRect when VisibleRect is not enabled
    ScreenId screenId = mirrorNode.GetScreenId();
    RectI visibleRect = sourceNode.GetAbsDrawRect();
    auto mirrorScreenNode = std::static_pointer_cast<RSScreenRenderNode>(mirrorNode.GetParent().lock());
    if (mirrorScreenNode) {
        const auto& screenProperty = mirrorScreenNode->GetScreenProperty();
        if (screenProperty.GetEnableVisibleRect()) {
            const auto& rect = screenProperty.GetVisibleRect();
            visibleRect = {rect.x, rect.y, rect.w, rect.h};
        }
    }

    const auto& specialLayerMgr = sourceNode.GetSpecialLayerMgr();
    // Virtual screen ignores the snapshotskip flag.
    auto totalSpecialLayerType = (specialLayerMgr.Get() & ~SpecialLayerType::HAS_SNAPSHOT_SKIP)
        | SpecialLayerType::HAS_BLACK_LIST;
    // Only one bit representing the currently processed type
    uint32_t currentType = SpecialLayerType::HAS_SECURITY;
    // skip security process if virtual screen is security exemption
    currentType = mirrorNode.GetSecurityExemption() ? currentType << 1 : currentType;
    bool hasSlInVisibleRect = false;
    // Terminate loop when currentType is outside the totalSpecialLayerType
    while (currentType <= totalSpecialLayerType && !hasSlInVisibleRect) {
        bool isCurrentTypeEnable = (currentType & totalSpecialLayerType) != 0;
        if (isCurrentTypeEnable) {
            const auto nodeIds = currentType & HAS_SCREEN_SPECIAL ?
                specialLayerMgr.GetIdsWithScreen(screenId, currentType) : specialLayerMgr.GetIds(currentType);
            hasSlInVisibleRect = CheckCurrentTypeIntersectVisibleRect(nodeIds, currentType, visibleRect);
        }
        currentType <<= 1;
    }

    sourceNode.GetMultableSpecialLayerMgr().SetHasSlInVisibleRect(screenId, hasSlInVisibleRect);
}

bool RSSpecialLayerUtils::CheckCurrentTypeIntersectVisibleRect(const std::unordered_set<NodeId>& nodeIds,
    uint32_t currentType, const RectI& visibleRect)
{
    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    bool hasSlInVisibleRect = false;
    for (auto nodeId : nodeIds) {
        const auto& surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(
            nodeMap.GetRenderNode(nodeId));
        if (surfaceNode == nullptr) {
            continue;
        }
        const auto& absDrawRect = surfaceNode->GetAbsDrawRect();
        // skip screen intersection test for skip-layer-only capture window nodes
        if (currentType == SpecialLayerType::HAS_SKIP &&
            surfaceNode->GetName().find(CAPTURE_WINDOW_NAME) != std::string::npos) {
            continue;
        }
        if (absDrawRect.Intersect(visibleRect) || surfaceNode->IsFirstLevelCrossNode()) {
            RS_TRACE_NAME_FMT("CheckSpecialLayerIntersectMirrorDisplay node:[%s], IsFirstLevelCrossNode:[%d]",
                surfaceNode->GetName().c_str(), surfaceNode->IsFirstLevelCrossNode());
            hasSlInVisibleRect = true;
            break;
        }
    }
    return hasSlInVisibleRect;
}

DisplaySpecialLayerState RSSpecialLayerUtils::GetSpecialLayerStateInVisibleRect(
    RSLogicalDisplayRenderParams* displayParams, RSScreenRenderParams* screenParams)
{
    const auto& specialLayerManager = displayParams->GetSpecialLayerMgr();
    ScreenId screenId = displayParams->GetScreenId();
    const auto& screenProperty = screenParams->GetScreenProperty();
    bool hideCursor = screenProperty.GetCursorMode() == RSVirtualScreenCursorMode::HIDE;
    bool hasEffectiveWhiteList = HasEffectiveWhiteList(*displayParams, *screenParams);
    bool hasGeneralSpecialLayer = hasEffectiveWhiteList ||
        hideCursor || specialLayerManager.GetHasSlInVisibleRect(screenId);
    RS_LOGD("%{public}sWhiteList:%{public}d, HideCursor:%{public}d, "
        "HasSlInVisibleRect:%{public}d", __func__, hasEffectiveWhiteList,
        hideCursor, specialLayerManager.GetHasSlInVisibleRect(screenId));
    
    return hasGeneralSpecialLayer ? DisplaySpecialLayerState::HAS_SPECIAL_LAYER :
        DisplaySpecialLayerState::NO_SPECIAL_LAYER;
}

DisplaySpecialLayerState RSSpecialLayerUtils::GetSpecialLayerStateInSubTree(
    RSLogicalDisplayRenderParams& displayParams, RSScreenRenderParams* screenParams)
{
    auto& uniRenderThread = RSUniRenderThread::Instance();
    const auto& specialLayerManager = displayParams.GetSpecialLayerMgr();
    bool hasGeneralSpecialLayer = specialLayerManager.Find(VIRTUALSCREEN_HAS_SPECIAL) ||
        screenParams->GetHDRPresent() || uniRenderThread.IsColorFilterModeOn();
    RS_LOGD("%{public}s:%{public}" PRIu32 ", CurtainScreen:%{public}d, "
        "HDRPresent:%{public}d, ColorFilter:%{public}d", __func__, specialLayerManager.Get(),
        uniRenderThread.IsCurtainScreenOn(), screenParams->GetHDRPresent(), uniRenderThread.IsColorFilterModeOn());
    
    ScreenId screenId = displayParams.GetScreenId();
    const auto& screenProperty = screenParams->GetScreenProperty();
    if (RSUniRenderThread::GetCaptureParam().isSnapshot_) {
        hasGeneralSpecialLayer |= (specialLayerManager.Find(SpecialLayerType::HAS_SNAPSHOT_SKIP) ||
            uniRenderThread.IsCurtainScreenOn());
    } else {
        hasGeneralSpecialLayer |= HasEffectiveWhiteList(displayParams, *screenParams)
            || screenProperty.GetCursorMode() == RSVirtualScreenCursorMode::HIDE
            || specialLayerManager.FindWithScreen(screenId, SpecialLayerType::HAS_BLACK_LIST);
    }

    if (hasGeneralSpecialLayer) {
        return DisplaySpecialLayerState::HAS_SPECIAL_LAYER;
    }
    return displayParams.HasCaptureWindow() ? DisplaySpecialLayerState::CAPTURE_WINDOW :
        DisplaySpecialLayerState::NO_SPECIAL_LAYER;
}

void RSSpecialLayerUtils::DumpScreenSpecialLayer(const std::string& funcName,
    SpecialLayerType type, ScreenId screenId, const std::unordered_set<NodeId>& nodeIds)
{
    std::ostringstream out;
    for (const auto nodeId : nodeIds) {
        out << nodeId << " ";
    }
    RS_LOGI("%{public}s : specialLayerType[%{public}" PRIu32 "] screenId[%{public}" PRIu64 "] set[%{public}s]",
        funcName.c_str(), type, screenId, out.str().c_str());
}

void RSSpecialLayerUtils::DumpGlobalBlackList(const std::string& funcName)
{
    const auto& globalBlackList = ScreenSpecialLayerInfo::GetGlobalBlackList();
    std::ostringstream out;
    for (const auto nodeId : globalBlackList) {
        out << nodeId << " ";
    }
    RS_LOGI("%{public}s : global blacklist size[%{public}zu] list[%{public}s]", funcName.c_str(),
        globalBlackList.size(), out.str().c_str());
}

bool RSSpecialLayerUtils::NeedProcessSecLayerInDisplay(bool enableVisibleRect, RSScreenRenderParams& mirrorScreenParam,
    RSLogicalDisplayRenderParams& mirrorParam, RSLogicalDisplayRenderParams& sourceParam)
{
    // Record capture filters by its own white list and masks each included SECURITY surface by its bounds.
    // A security surface elsewhere in the source display must not mask the whole record output.
    if (mirrorParam.IsRecordSessionActive()) {
        return false;
    }
    // Skip security layer processing if: has security exemption, not a security display, or
    // GetVirtualSecLayerOption() != 0 ( 0 = full screen black, 1 = window black )
    if (mirrorParam.GetSecurityExemption() ||
        !mirrorParam.IsSecurityDisplay() ||
        mirrorScreenParam.GetScreenProperty().GetVirtualSecLayerOption() != 0) {
        return false;
    }
    return enableVisibleRect ? mirrorParam.HasSecLayerInVisibleRect() :
        sourceParam.GetSpecialLayerMgr().Find(SpecialLayerType::HAS_SECURITY);
}

bool RSSpecialLayerUtils::HasMirrorDisplay(const RSRenderNodeMap& nodeMap)
{
    ScreenSpecialLayerInfo::ClearScreenMirrorSourceMap();
    bool hasMirrorDisplay = false;
    nodeMap.TraverseLogicalDisplayNodes(
        [&hasMirrorDisplay](const std::shared_ptr<RSLogicalDisplayRenderNode>& node) {
            if (node == nullptr) {
                return;
            }
            if (auto mirrorSource = node->GetMirrorSource().lock()) {
                hasMirrorDisplay = true;
                ScreenSpecialLayerInfo::UpdateScreenMirrorSourceMap(node->GetScreenId(), mirrorSource->GetScreenId());
            }
        }
    );
    return hasMirrorDisplay;
}

std::unordered_set<NodeId> RSSpecialLayerUtils::GetMergeBlackListInMainThread(const RSScreenProperty& screenProperty)
{
    if (!screenProperty.EnableSkipWindow()) {
        return screenProperty.GetBlackList();
    }
    std::unordered_set<NodeId> blackList = screenProperty.GetBlackList();
    const auto& globalBlackList = ScreenSpecialLayerInfo::GetGlobalBlackList();
    blackList.insert(globalBlackList.begin(), globalBlackList.end());
    return blackList;
}

std::unordered_set<NodeId> RSSpecialLayerUtils::GetMergeBlackListInRenderThread(const RSScreenProperty& screenProperty)
{
    std::unordered_set<NodeId> blackList = screenProperty.GetBlackList();
    if (!screenProperty.EnableSkipWindow()) {
        return blackList;
    }
    const auto& params = RSRenderThreadParamsManager::Instance().GetRSRenderThreadParams();
    if (params != nullptr) {
        const auto& param = params->GetScreenSpecialLayerParam();
        const auto& globalBlackList = param.GetGlobalBlackList();
        blackList.insert(globalBlackList.begin(), globalBlackList.end());
    }
    return blackList;
}

SpecialLayerRenderParam RSSpecialLayerUtils::BuildSpecialLayerRenderParam(const RSScreenRenderParams& screenParams,
    const RSLogicalDisplayRenderParams& params, bool isWiredScreen)
{
    SpecialLayerRenderParam state;
    const auto& screenProperty = screenParams.GetScreenProperty();
    state.blackList = GetMergeBlackListInRenderThread(screenProperty);
    state.securityDisplay = params.IsSecurityDisplay();
    if (!isWiredScreen) {
        state.cursorMode = screenProperty.GetCursorMode();
        state.secExemption = params.GetSecurityExemption();
    }
    // A record session filters by its own snapshot white list regardless of the real output
    // security state or the wired/virtual composite type; only ordinary virtual output uses the
    // screen property white list.
    if (params.IsRecordSessionActive()) {
        state.whiteList = params.GetRecordWhiteListIds();
    } else if (!isWiredScreen) {
        state.whiteList = screenProperty.GetWhiteList();
    }
    return state;
}

void RSSpecialLayerUtils::UpdateInfoWithGlobalBlackList(const RSRenderNodeMap& nodeMap)
{
    nodeMap.TraverseScreenNodes(
        [](std::shared_ptr<RSScreenRenderNode> screenRenderNode) {
            if (screenRenderNode == nullptr) {
                return;
            }
            auto screenProperty = screenRenderNode->GetScreenProperty();
            if (!screenProperty.EnableSkipWindow()) {
                return;
            }
            ScreenSpecialLayerInfo::Update(SpecialLayerType::IS_BLACK_LIST, screenProperty.GetScreenId(),
                GetMergeBlackListInMainThread(screenProperty));
        }
    );
    NotifyScreenSpecialLayerChange();
}

void RSSpecialLayerUtils::UpdateScreenSpecialLayer(const RSScreenProperty& screenProperty)
{
    for (auto [type, getFunc] : GET_SCREEN_SPECIAL_LAYER) {
        ScreenSpecialLayerInfo::Update(type, screenProperty.GetScreenId(), getFunc(screenProperty));
    }
    NotifyScreenSpecialLayerChange();
}

void RSSpecialLayerUtils::UpdateScreenSpecialLayer(const RSScreenProperty& screenProperty, ScreenPropertyType type)
{
    auto propertIter = SCREEN_SPECIAL_LAYER_PROPERTY.find(type);
    if (propertIter == SCREEN_SPECIAL_LAYER_PROPERTY.end()) {
        return;
    }
    SpecialLayerType specialLayerType = propertIter->second;
    auto funcIter = GET_SCREEN_SPECIAL_LAYER.find(specialLayerType);
    if (funcIter == GET_SCREEN_SPECIAL_LAYER.end()) {
        return;
    }
    GetFunc getfunc = funcIter->second;
    ScreenSpecialLayerInfo::Update(specialLayerType, screenProperty.GetScreenId(), getfunc(screenProperty));
    NotifyScreenSpecialLayerChange();
}

void RSSpecialLayerUtils::NotifyScreenSpecialLayerChange()
{
    // used to mark changes in special layers for other features
}

void RSSpecialLayerUtils::DealWithSpecialLayer(
    RSSurfaceRenderNode& surfaceNode, RSLogicalDisplayRenderNode& displayNode, bool needCalcScreenSpecialLayer)
{
    // Handle the cross-screen node if it exists.
    auto sourceCrossNode = surfaceNode.IsCloneCrossNode() ? surfaceNode.GetSourceCrossNode().lock() : nullptr;
    auto sourceNodePtr = sourceCrossNode ? sourceCrossNode->ReinterpretCastTo<RSSurfaceRenderNode>() : nullptr;
    RSSurfaceRenderNode& sourceNode = sourceNodePtr ? *sourceNodePtr : surfaceNode;

    UpdateSpecialLayersRecord(sourceNode, displayNode);
    UpdateScreenSpecialLayersRecord(sourceNode, surfaceNode, displayNode, needCalcScreenSpecialLayer);
}

void RSSpecialLayerUtils::UpdateScreenSpecialLayersRecord(RSSurfaceRenderNode& sourceNode,
    RSSurfaceRenderNode& surfaceNode, RSLogicalDisplayRenderNode& displayNode, bool needCalcScreenSpecialLayer)
{
    sourceNode.GetMultableSpecialLayerMgr().ClearScreenSpecialLayer();
    if (!needCalcScreenSpecialLayer) {
        return;
    }
    // update blacklist
    auto blacklistScreenIds = ScreenSpecialLayerInfo::QueryEnableScreen(
        SpecialLayerType::IS_BLACK_LIST, {sourceNode.GetId(), sourceNode.GetLeashPersistentId()});
    for (const auto screenId : blacklistScreenIds) {
        sourceNode.SetScreenSpecialLayerStatus(screenId, SpecialLayerType::IS_BLACK_LIST, true);
        displayNode.GetMultableSpecialLayerMgr().AddIdsWithScreen(
            screenId, SpecialLayerType::IS_BLACK_LIST, sourceNode.GetId());
    }
}

void RSSpecialLayerUtils::UpdateSpecialLayersRecord(
    RSSurfaceRenderNode& surfaceNode, RSLogicalDisplayRenderNode& displayNode)
{
    if (!surfaceNode.ShouldPaint()) {
        return;
    }
    auto specialLayerMgr = surfaceNode.GetMultableSpecialLayerMgr();
    if (specialLayerMgr.Find(SpecialLayerType::HAS_SECURITY)) {
        displayNode.AddSecurityLayer(
            surfaceNode.IsLeashWindow() ? surfaceNode.GetLeashPersistentId() : surfaceNode.GetId());
        displayNode.AddSecurityVisibleLayer(surfaceNode.GetId());
    }
    auto specialLayerType = specialLayerMgr.Get();
    if (surfaceNode.GetName().find(CAPTURE_WINDOW_NAME) != std::string::npos) {
        specialLayerType &= ~SpecialLayerType::HAS_SKIP;
    }
    displayNode.GetMultableSpecialLayerMgr().AddIds((specialLayerType >> SPECIAL_TYPE_NUM), surfaceNode.GetId());
    if (surfaceNode.IsSpecialLayerChanged()) {
        displayNode.SetDisplaySpecialSurfaceChanged(true);
    }
}

DrawType RSSpecialLayerUtils::GetDrawTypeInSecurityDisplay(
    const RSSurfaceRenderParams& surfaceParams, const RSRenderThreadParams& uniParams)
{
    if (!uniParams.IsSecurityDisplay()) {
        return DrawType::NONE;
    }

    const auto& slManager = surfaceParams.GetSpecialLayerMgr();
    if (slManager.Find(SpecialLayerType::SECURITY) && !uniParams.GetSecExemption()) {
        return DrawType::DRAW_BLACK;
    }

    if (slManager.Find(SpecialLayerType::SKIP)) {
        return DrawType::SKIP_DRAW;
    }
    return DrawType::NONE;
}

DrawType RSSpecialLayerUtils::GetDrawTypeInSnapshot(const RSSurfaceRenderParams& surfaceParams)
{
    const auto& captureParam = RSUniRenderThread::GetCaptureParam();
    if (captureParam.needCaptureSpecialLayer_) {
        return DrawType::NONE;
    }
    const auto& specialLayerManager = surfaceParams.GetSpecialLayerMgr();
    bool isSecLayer = specialLayerManager.Find(SpecialLayerType::SECURITY);

    bool needSkipDrawWhite = captureParam.isNeedBlur_ || captureParam.isSelfCapture_;
    if (captureParam.isSingleSurface_ && UNLIKELY(isSecLayer && !needSkipDrawWhite)) {
        return DrawType::DRAW_WHITE;
    }

    if (UNLIKELY(isSecLayer && !captureParam.isSingleSurface_)) {
        return DrawType::DRAW_BLACK;
    }

    if (specialLayerManager.Find(SpecialLayerType::SKIP | SpecialLayerType::SNAPSHOT_SKIP)) {
        return DrawType::SKIP_DRAW;
    }
    return DrawType::NONE;
}

bool RSSpecialLayerUtils::IsSpecialLayerEnable()
{
    const auto& captureParam = RSUniRenderThread::GetCaptureParam();
    if (captureParam.isSnapshot_ && !captureParam.isSingleSurface_) {
        return true;
    }
    const auto& uniParam = RSUniRenderThread::Instance().GetRSRenderThreadParams();
    if (uniParam == nullptr) {
        return false;
    }
    bool isVirtual = RSProcessor::ReinterpretCast<RSUniRenderVirtualProcessor>(uniParam->GetRSProcessor()) != nullptr;
    return uniParam->HasPhysicMirror() || (isVirtual && uniParam->IsSecurityDisplay());
}

bool RSSpecialLayerUtils::IsSurfaceInBlackList(const RSSurfaceRenderParams& surfaceParams)
{
    // Snapshot checks the blackList carried by CaptureParam, mirror screen and security display check the
    // screen blackList carried by the render thread params, the two blackLists must not be mixed.
    const auto& captureParam = RSUniRenderThread::GetCaptureParam();
    const auto& blackList =
        captureParam.isSnapshot_ ? captureParam.blackList_ : RSUniRenderThread::Instance().GetBlackList();
    if (blackList.find(surfaceParams.GetLeashPersistentId()) != blackList.end()) {
        RS_LOGD("%{public}s: (LeashPersistentId:[%{public}" PRIu64 "]) is in black list",
            __func__, surfaceParams.GetLeashPersistentId());
        return true;
    }
    if (blackList.find(surfaceParams.GetId()) != blackList.end()) {
        RS_LOGD("%{public}s: (surfaceParamsId:[%{public}" PRIu64 "]) is in black list",
            __func__, surfaceParams.GetId());
        return true;
    }
    return false;
}

std::optional<bool> RSSpecialLayerUtils::GetCursorModeSkipDecision(const RSSurfaceRenderParams& surfaceParams)
{
    if (surfaceParams.GetSurfaceNodeType() != RSSurfaceNodeType::CURSOR_NODE) {
        return std::nullopt;
    }
    switch (RSUniRenderThread::Instance().GetCursorMode()) {
        case RSVirtualScreenCursorMode::HIDE:
            RS_LOGD("%{public}s: cursor node is hidden", __func__);
            return true;
        case RSVirtualScreenCursorMode::FORCE_RENDER:
            RS_LOGD("%{public}s: cursor node force render", __func__);
            return false;
        default:
            return std::nullopt;
    }
}

bool RSSpecialLayerUtils::IsWhiteListNode()
{
    // if virtual screen white list is empty, don't skip draw
    if (RSUniRenderThread::Instance().GetWhiteList().empty()) {
        return true;
    }
    // check if the parent node or itself has been recorded as whitelist RootId
    return !WhiteListRootIdStack::IsWhiteListRootIdsEmpty();
}

bool RSSpecialLayerUtils::CheckIfSurfaceSkipInMirrorOrScreenshot(
    const RSSurfaceRenderParams& surfaceParams, const RSPaintFilterCanvas& canvas)
{
    if (!IsSpecialLayerEnable() && !RSUniRenderThread::GetCaptureParam().isWindowRecord_) {
        return false;
    }
    // Rule priority: id blackList > cursorMode > id whiteList.
    if (IsSurfaceInBlackList(surfaceParams)) {
        return true;
    }
    if (auto cursorSkip = GetCursorModeSkipDecision(surfaceParams); cursorSkip.has_value()) {
        return *cursorSkip;
    }
    // Check white list (don't check sub thread drawing).
    if (!canvas.GetIsParallelCanvas() && !IsWhiteListNode()) {
        RS_LOGD("%{public}s: (id:[%{public}" PRIu64 "]) isn't in white list", __func__, surfaceParams.GetId());
        return true;
    }
    return false;
}

void RSSpecialLayerUtils::ProcessWhiteListRect(RSPaintFilterCanvas& canvas, const RSRenderThreadParams& uniParam,
    const RSScreenProperty& mirrorScreenProperty, const RSLogicalDisplayRenderParams& sourceLogicalParam,
    const std::shared_ptr<RSSLRScaleFunction>& scaleManager)
{
    auto screenId = mirrorScreenProperty.GetScreenId();
    const auto& whiteListRects = uniParam.GetScreenSpecialLayerParam().GetWhiteListRectByScreenId(screenId);
    if (whiteListRects.size() != 1) {
        RS_LOGD("%{public}s: skip, screen %{public}" PRIu64 " whitelist rect count = %{public}zu", __func__, screenId,
            whiteListRects.size());
        return;
    }

    RectT<uint32_t> cropRect =
        CalcWhiteListCropRect(canvas, whiteListRects[0], mirrorScreenProperty, sourceLogicalParam, scaleManager);
    // An empty crop is still reported to HWC to keep the existing metadata convention.
    SetWhiteListCropRectToMetaData(uniParam, screenId, cropRect);
    ClipCanvasByWhiteListRect(canvas, uniParam, screenId, cropRect);
}

RectT<uint32_t> RSSpecialLayerUtils::CalcWhiteListCropRect(RSPaintFilterCanvas& canvas,
    const Drawing::Rect& whiteListRect, const RSScreenProperty& mirrorScreenProperty,
    const RSLogicalDisplayRenderParams& sourceLogicalParam, const std::shared_ptr<RSSLRScaleFunction>& scaleManager)
{
    Drawing::Rect screenRect = GetScreenRectOfMirrorSource(mirrorScreenProperty, sourceLogicalParam);
    if (whiteListRect.IsEmpty() || !whiteListRect.IsIntersect(screenRect)) {
        RS_LOGD("%{public}s: skip map, whitelist rect is empty or disjoint", __func__);
        return RectT<uint32_t>();
    }

    // SLR scaling does not scale the canvas, so the map matrix has to come from the scale manager.
    Drawing::Matrix matrix = (RSSystemProperties::GetSLRScaleEnabled() && scaleManager != nullptr)
        ? scaleManager->GetScaleMatrix() : canvas.GetTotalMatrix();
    Drawing::Rect mappedWhiteListRect;
    matrix.MapRect(mappedWhiteListRect, whiteListRect);
    Drawing::Rect mappedScreenRect;
    matrix.MapRect(mappedScreenRect, screenRect);

    RectT<uint32_t> whiteListRectU = ConvertDrawingRectToUint32Rect(mappedWhiteListRect, true);
    RectT<uint32_t> screenRectU = ConvertDrawingRectToUint32Rect(mappedScreenRect, false);
    RectT<uint32_t> cropRect = whiteListRectU.IntersectRect(screenRectU);
    DrawDebugRect(canvas, Drawing::Color::COLOR_WHITE, whiteListRectU);
    DrawDebugRect(canvas, Drawing::Color::COLOR_BLUE, screenRectU);
    DrawDebugRect(canvas, Drawing::Color::COLOR_YELLOW, cropRect);
    return cropRect;
}

void RSSpecialLayerUtils::SetWhiteListCropRectToMetaData(
    const RSRenderThreadParams& uniParam, ScreenId screenId, RectT<uint32_t> cropRect)
{
    auto virtualProcessor = RSProcessor::ReinterpretCast<RSUniRenderVirtualProcessor>(uniParam.GetRSProcessor());
    if (virtualProcessor == nullptr) {
        return;
    }

    HDI::Display::Graphic::Common::V1_0::BufferHandleMetaRegion metaRegion { cropRect.left_, cropRect.top_,
        cropRect.width_, cropRect.height_ };
    RS_TRACE_NAME_FMT("%s:screen %" PRIu64 " set white list rect[%" PRIu32 ", %" PRIu32 ", %" PRIu32 ", %" PRIu32 "]",
        __func__, screenId, metaRegion.left, metaRegion.top, metaRegion.width, metaRegion.height);
    virtualProcessor->SetCropRectForMetadata(metaRegion);
    RS_LOGD("%{public}s: screen %{public}" PRIu64 " set white list rect"
        "[%{public}" PRIu32 ", %{public}" PRIu32 ", %{public}" PRIu32 ", %{public}" PRIu32 "]",
        __func__, screenId, metaRegion.left, metaRegion.top, metaRegion.width, metaRegion.height);
}

void RSSpecialLayerUtils::ClipCanvasByWhiteListRect(
    RSPaintFilterCanvas& canvas, const RSRenderThreadParams& uniParam, ScreenId screenId, RectT<uint32_t> cropRect)
{
    if (cropRect.IsEmpty()) {
        RS_LOGD("%{public}s: skip, screen %{public}" PRIu64 " crop rect is empty", __func__, screenId);
        return;
    }
    // Only a force rendered cursor can escape the id white list, so only that mode needs a clip.
    const auto& param = uniParam.GetSpecialLayerRenderParam();
    if (param.cursorMode != RSVirtualScreenCursorMode::FORCE_RENDER || param.whiteList.empty()) {
        return;
    }
    constexpr uint32_t int32Max = static_cast<uint32_t>(INT32_MAX);
    int32_t left = static_cast<int32_t>(std::min(cropRect.left_, int32Max));
    int32_t top = static_cast<int32_t>(std::min(cropRect.top_, int32Max));
    int32_t right = static_cast<int32_t>(std::min(cropRect.GetRight(), int32Max));
    int32_t bottom = static_cast<int32_t>(std::min(cropRect.GetBottom(), int32Max));
    Drawing::Region clipRegion;
    RS_TRACE_NAME_FMT("%s:screen %" PRIu64 " rect[%" PRId32 ", %" PRId32 ", %" PRId32 ", %" PRId32 "]", __func__,
        screenId, left, top, right, bottom);
    RS_LOGD("%{public}s:screen %{public}" PRIu64 " rect[%{public}" PRId32 ", %{public}" PRId32 ", "
        "%{public}" PRId32 ", %{public}" PRId32 "]", __func__, screenId, left, top, right, bottom);
    clipRegion.SetRect({ left, top, right, bottom });
    canvas.ClipRegion(clipRegion, Drawing::ClipOp::INTERSECT);
}

void RSSpecialLayerUtils::DrawDebugRect(RSPaintFilterCanvas& canvas, Drawing::Color color, RectT<uint32_t> rect)
{
    if (!RSSystemParameters::GetCropRectDebugOverlayEnabled()) {
        return;
    }
    RSAutoCanvasRestore acr(&canvas);
    canvas.SetMatrix(Drawing::Matrix());
    Drawing::Pen debugPen;
    debugPen.SetColor(color);
    float width = 4.0f;
    debugPen.SetWidth(width);
    canvas.AttachPen(debugPen);
    Drawing::Rect cropRect(rect.left_, rect.top_, rect.left_ + rect.width_, rect.top_ + rect.height_);
    canvas.DrawRect(cropRect);
    canvas.DetachPen();
}

uint32_t RSSpecialLayerUtils::ConvertFloatToUint32(float value)
{
    if (std::isnan(value) || ROSEN_LE(value, 0.f)) {
        return 0u;
    }
    if (ROSEN_GE(value, static_cast<float>(UINT32_MAX))) {
        return UINT32_MAX;
    }
    return static_cast<uint32_t>(value);
}

void RSSpecialLayerUtils::CollectWhiteListRect(RSSurfaceRenderNode& node, bool hasMirrorDisplay,
    bool isRotating, RSScreenRenderNode& ancestorScreenNode, bool needConvertMatrix)
{
    if (!hasMirrorDisplay || isRotating) {
        return;
    }
    auto boundsGeometry = node.GetRenderProperties().GetBoundsGeometry();
    if (boundsGeometry == nullptr) {
        RS_LOGE("%{public}s boundsGeometry is nullptr.", __func__);
        return;
    }
    auto enableScreenIds = ScreenSpecialLayerInfo::QueryEnableScreen(
        SpecialLayerType::IS_WHITE_LIST, {node.GetId(), node.GetLeashPersistentId()});
    for (auto it = enableScreenIds.begin(); it != enableScreenIds.end();) {
        ScreenId mirrorSourceId = ScreenSpecialLayerInfo::GetMirrorSourceScreenId(*it);
        if (mirrorSourceId == INVALID_SCREEN_ID || mirrorSourceId != ancestorScreenNode.GetScreenId()) {
            it = enableScreenIds.erase(it);
        } else {
            it++;
        }
    }
    // Process the drawing area of cross-screen nodes
    auto absRectI = boundsGeometry->GetAbsRect();
    Drawing::Rect absRect(absRectI.GetLeft(), absRectI.GetTop(), absRectI.GetRight(), absRectI.GetBottom());
    if (needConvertMatrix) {
        Drawing::Rect mappedRect;
        node.GetCrossNodeSkipDisplayConversionMatrix(ancestorScreenNode.GetId()).MapRect(mappedRect, absRect);
        absRect = mappedRect;
    }
    RSMainThread::Instance()->AddWhiteListRect(enableScreenIds, absRect);
}

RectT<uint32_t> RSSpecialLayerUtils::ConvertDrawingRectToUint32Rect(const Drawing::Rect& rect, bool expandPixels)
{
    // When expandPixels is true, the result rect is expanded outward (floor for left/top, ceil for right/bottom).
    // When expandPixels is false, the result rect is shrunk inward (ceil for left/top, floor for right/bottom).
    uint32_t left = ConvertFloatToUint32(expandPixels ? std::floor(rect.GetLeft()) : std::ceil(rect.GetLeft()));
    uint32_t top = ConvertFloatToUint32(expandPixels ? std::floor(rect.GetTop()) : std::ceil(rect.GetTop()));
    uint32_t right = ConvertFloatToUint32(expandPixels ? std::ceil(rect.GetRight()) : std::floor(rect.GetRight()));
    uint32_t bottom = ConvertFloatToUint32(expandPixels ? std::ceil(rect.GetBottom()) : std::floor(rect.GetBottom()));
    uint32_t width = right >= left ? right - left : 0;
    uint32_t height = bottom >= top ? bottom - top : 0;
    return RectT<uint32_t>(left, top, width, height);
}

Drawing::Rect RSSpecialLayerUtils::GetScreenRectOfMirrorSource(
    const RSScreenProperty& mirrorScreenProperty, const RSLogicalDisplayRenderParams& sourceLogicalParam)
{
    Drawing::Rect screenRect(sourceLogicalParam.GetOffsetX(), sourceLogicalParam.GetOffsetY(),
        sourceLogicalParam.GetOffsetX() + sourceLogicalParam.GetFixedWidth(),
        sourceLogicalParam.GetOffsetY() + sourceLogicalParam.GetFixedHeight());
    if (mirrorScreenProperty.GetEnableVisibleRect()) {
        const auto& rect = mirrorScreenProperty.GetVisibleRect();
        screenRect = Drawing::Rect(static_cast<float>(rect.x), static_cast<float>(rect.y),
            static_cast<float>(rect.x + rect.w), static_cast<float>(rect.y + rect.h));
    }
    return screenRect;
}
} // namespace Rosen
} // namespace OHOS

