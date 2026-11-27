/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include <unordered_set>

#include "rs_trace.h"

#include "pipeline/rs_context.h"
#include "pipeline/rs_logical_display_render_node.h"

#include "params/rs_logical_display_render_params.h"
#include "pipeline/rs_screen_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "property/rs_point_light_manager.h"
#include "visitor/rs_node_visitor.h"

namespace OHOS::Rosen {
namespace {
constexpr size_t MAX_RECORD_SURFACE_ANCESTOR_DEPTH = 256;

struct WindowRecordSurface {
    bool paintable = false;
    // True when this window or any ancestor, up to and including the logical display, animates.
    bool hasAnimation = false;
    std::shared_ptr<RSLogicalDisplayRenderNode> displayNode;
    bool isMainWindow = false;
    DrawableV2::RSRenderNodeDrawableAdapter::SharedPtr drawable;
};

// Returns the real owning display, ancestor-aware paintability and animation; stamped
// logicalDisplayNodeId_ is stale after reparenting. Off-tree, display-less or over-deep chains fail
// closed.
WindowRecordSurface ResolveWindowRecordSurfaceState(const RSSurfaceRenderNode& surfaceNode)
{
    WindowRecordSurface surface;
    if (!surfaceNode.IsOnTheTree()) {
        return surface;
    }
    surface.paintable = surfaceNode.ShouldPaint();
    surface.hasAnimation = surfaceNode.GetAnimateState() || surfaceNode.GetCurFrameHasAnimation();
    auto parent = surfaceNode.GetParent().lock();
    for (size_t depth = 0; parent != nullptr && depth < MAX_RECORD_SURFACE_ANCESTOR_DEPTH; ++depth) {
        surface.paintable = surface.paintable && parent->ShouldPaint();
        surface.hasAnimation = surface.hasAnimation || parent->GetCurFrameHasAnimation();
        if (parent->GetType() == RSRenderNodeType::LOGICAL_DISPLAY_NODE) {
            surface.displayNode = RSBaseRenderNode::ReinterpretCast<RSLogicalDisplayRenderNode>(parent);
            return surface;
        }
        parent = parent->GetParent().lock();
    }
    // Fail closed: a display-less or over-deep chain opens neither gate.
    return WindowRecordSurface{};
}

struct WindowRecordSurfaceSnapshot {
    std::vector<WindowRecordSurface> surfaces;
    std::unordered_set<NodeId> whiteListIds;
};

WindowRecordSurfaceSnapshot ResolveWindowRecordSurfaces(
    const RSRenderNodeMap& nodeMap, const std::vector<NodeId>& bboxIds,
    const std::vector<NodeId>& nonBboxIds)
{
    WindowRecordSurfaceSnapshot snapshot;
    std::unordered_set<NodeId> processedIds;
    bool hasMainWindow = false;
    snapshot.surfaces.reserve(bboxIds.size());
    for (NodeId windowId : bboxIds) {
        // Zero is invalid in both id spaces and must not become an allow-all id.
        if (windowId == INVALID_NODEID || !processedIds.insert(windowId).second) {
            continue;
        }
        snapshot.whiteListIds.insert(windowId);
        auto surfaceNode = nodeMap.GetRenderNode<RSSurfaceRenderNode>(windowId);
        if (surfaceNode == nullptr) {
            continue;
        }
        hasMainWindow = hasMainWindow || surfaceNode->IsMainWindowType();
        auto surface = ResolveWindowRecordSurfaceState(*surfaceNode);
        surface.isMainWindow = surfaceNode->IsMainWindowType();
        if (surface.isMainWindow) {
            surface.drawable = surfaceNode->GetRenderDrawable();
        }
        snapshot.surfaces.emplace_back(std::move(surface));
    }
    for (NodeId windowId : nonBboxIds) {
        if (windowId != INVALID_NODEID) {
            snapshot.whiteListIds.insert(windowId);
        }
    }
    // L2 joins the capture white list but cannot activate it without a main window in the bbox list.
    if (!hasMainWindow) {
        snapshot.whiteListIds.clear();
    }
    return snapshot;
}

bool IsValidWindowRecordSourceDisplay(const std::shared_ptr<RSLogicalDisplayRenderNode>& candidate)
{
    if (candidate == nullptr || candidate->GetRenderDrawable() == nullptr) {
        return false;
    }
    auto parentScreen = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(candidate->GetParent().lock());
    return parentScreen != nullptr && parentScreen->GetScreenId() == candidate->GetScreenId();
}

std::shared_ptr<RSLogicalDisplayRenderNode> SelectWindowRecordSourceDisplay(
    const RSRenderNodeMap& nodeMap, const std::vector<NodeId>& ids)
{
    for (NodeId windowId : ids) {
        auto surfaceNode = nodeMap.GetRenderNode<RSSurfaceRenderNode>(windowId);
        if (surfaceNode == nullptr || !surfaceNode->IsMainWindowType() ||
            surfaceNode->GetRenderDrawable() == nullptr) {
            continue;
        }
        auto surface = ResolveWindowRecordSurfaceState(*surfaceNode);
        if (IsValidWindowRecordSourceDisplay(surface.displayNode)) {
            return surface.displayNode;
        }
    }
    return nullptr;
}
} // namespace

bool RSLogicalDisplayRenderNode::IsOnVirtualScreen() const
{
    if (screenId_ == INVALID_SCREEN_ID) {
        return false;
    }
    auto parent = GetParent().lock();
    auto screenNode = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(parent);
    return screenNode != nullptr && screenNode->GetScreenProperty().IsVirtual();
}

void RSLogicalDisplayRenderNode::SetWindowRecordConfig(const RSWindowRecordConfig& config)
{
    if (config.surfaceNodeIds.size() > MAX_WINDOW_RECORD_SURFACE_NUM ||
        config.nonBboxSurfaceNodeIds.size() > MAX_WINDOW_RECORD_SURFACE_NUM) {
        RS_LOGE("RSLogicalDisplayRenderNode::%{public}s too many record surfaces:%{public}zu/%{public}zu, "
            "keep previous", __func__, config.surfaceNodeIds.size(), config.nonBboxSurfaceNodeIds.size());
        return;
    }
    windowRecordConfig_ = config;
}

void RSLogicalDisplayRenderNode::ResolveWindowRecordSnapshot(RSLogicalDisplayRenderParams& param)
{
    std::vector<DrawableV2::RSRenderNodeDrawableAdapter::WeakPtr> surfaceDrawables;
    std::unordered_set<NodeId> whiteListIds;
    bool hasAnimation = false;
    // Resolve only while the output remains in MIRROR mode; IsRecordSessionActive() additionally
    // requires a virtual screen. A later MIRROR frame follows the next publication.
    const bool hasSession = !windowRecordConfig_.surfaceNodeIds.empty() && IsMirrorDisplay();
    // Main thread, per-frame prepare: the only place that may query RSRenderNodeMap and walk the
    // node tree. The render thread later consumes just the snapshots written here.
    auto context = hasSession ? GetContext().lock() : nullptr;
    if (context) {
        auto snapshot = ResolveWindowRecordSurfaces(context->GetNodeMap(),
            windowRecordConfig_.surfaceNodeIds, windowRecordConfig_.nonBboxSurfaceNodeIds);
        whiteListIds = std::move(snapshot.whiteListIds);
        // Consume only the relation published before this prepare. A published frame with no anchor
        // stays source-less; an anchor that becomes resolvable later waits for the next publication.
        auto sourceDisplay = GetMirrorSource().lock();
        auto sourceDrawable = sourceDisplay ? sourceDisplay->GetRenderDrawable() : nullptr;
        param.mirrorSourceDrawable_ = sourceDrawable;
        // Only paintable main windows on the published source contribute to the record bbox or the
        // animation freeze; a non-anchor or unpaintable window must not hold the output still.
        // Without a drawable anchor no display can take the recording: keep the surfaces empty so the
        // bbox and paintability gates stay closed.
        surfaceDrawables.reserve(snapshot.surfaces.size());
        for (auto& surface : snapshot.surfaces) {
            if (sourceDrawable == nullptr || surface.displayNode != sourceDisplay || !surface.paintable ||
                !surface.isMainWindow || surface.drawable == nullptr) {
                continue;
            }
            hasAnimation = hasAnimation || surface.hasAnimation;
            surfaceDrawables.emplace_back(std::move(surface.drawable));
        }
    }
    param.SetRecordSnapshot(std::move(surfaceDrawables), std::move(whiteListIds), hasAnimation);
}

void RSLogicalDisplayRenderNode::PublishWindowRecordMirrorSource()
{
    if (!HasWindowRecordConfig()) {
        return;
    }
    // Fail closed on an output that cannot hold a mirror relation: SetMirrorSource() no-ops outside
    // MIRROR mode, and an active record must never keep a stale configured source.
    if (!IsMirrorDisplay()) {
        ResetMirrorSource();
        return;
    }
    auto screenNode = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(GetParent().lock());
    if (screenNode == nullptr || !screenNode->GetScreenProperty().IsVirtual() ||
        screenNode->GetChildrenCount() != 1) {
        // Reject unsupported output topology; never fall back to whole-screen recording.
        EndWindowRecordSession();
        return;
    }
    auto context = GetContext().lock();
    auto sourceDisplay = context ? SelectWindowRecordSourceDisplay(
        context->GetNodeMap(), windowRecordConfig_.surfaceNodeIds) : nullptr;
    if (sourceDisplay == nullptr) {
        // Keep the session but drop the record-owned relation: never emit the configured
        // whole-screen mirror while no drawable anchor exists. Recovery is automatic.
        ResetMirrorSource();
        return;
    }
    SetMirrorSource(std::move(sourceDisplay));
}

void RSLogicalDisplayRenderNode::EndWindowRecordSession()
{
    const bool wasActive = HasWindowRecordConfig();
    ClearWindowRecordSession();
    if (!wasActive) {
        return;
    }
    // Release both record-owned layers: this display's relation and the parent output screen's
    // relation that early publication mirrored from it. The screen helper keeps its shared-source
    // count balanced and is idempotent when the relation is already empty.
    ResetMirrorSource();
    auto screenNode = RSBaseRenderNode::ReinterpretCast<RSScreenRenderNode>(GetParent().lock());
    if (screenNode != nullptr) {
        screenNode->PublishMirrorSourceFromDisplay(nullptr);
    }
}

RSLogicalDisplayRenderNode::RSLogicalDisplayRenderNode(NodeId id,
    const RSDisplayNodeConfig& config, const std::weak_ptr<RSContext>& context, bool isTextureExportNode)
    : RSRenderNode(id, context, isTextureExportNode), screenId_(config.screenId)
{
    RS_TRACE_NAME_FMT("RSLogicalDisplayRenderNode ctor id[%" PRIu64 "], %s", id, config.ToString().c_str());

    RS_LOGI("RSLogicalDisplayRenderNode ctor id[%{public}" PRIu64 "], %{public}s", id, config.ToString().c_str());
}

RSLogicalDisplayRenderNode::~RSLogicalDisplayRenderNode()
{
    RS_TRACE_NAME_FMT("RSLogicalDisplayRenderNode dtor, NodeId[%" PRIu64 "], screenId[%" PRIu64 "]", GetId(),
        screenId_);

    RS_LOGI("RSLogicalDisplayRenderNode dtor, NodeId[%{public}" PRIu64 "], screenId[%{public}" PRIu64 "]", GetId(),
        screenId_);

    RSPointLightManager::ReleaseInstance(GetLogicalDisplayNodeId());
}

void RSLogicalDisplayRenderNode::InitRenderParams()
{
    stagingRenderParams_ = std::make_unique<RSLogicalDisplayRenderParams>(GetId());
    DrawableV2::RSRenderNodeDrawableAdapter::OnGenerate(shared_from_this());
    if (renderDrawable_ == nullptr) {
        HILOG_COMM_ERROR("RSLogicalDisplayRenderNode::InitRenderParams failed");
        return;
    }
}

void RSLogicalDisplayRenderNode::OnSync()
{
    RSRenderNode::OnSync();
}

void RSLogicalDisplayRenderNode::QuickPrepare(const std::shared_ptr<RSNodeVisitor>& visitor,
    bool isParentPrepareInReverseOrder)
{
    if (!visitor) {
        return;
    }
    ApplyModifiers();
    visitor->QuickPrepareLogicalDisplayRenderNode(*this, isParentPrepareInReverseOrder);
    RSPointLightManager::Instance(GetLogicalDisplayNodeId())->PrepareLight();
}

void RSLogicalDisplayRenderNode::Prepare(const std::shared_ptr<RSNodeVisitor>& visitor)
{
    if (!visitor) {
        return;
    }
    ApplyModifiers();
    visitor->PrepareLogicalDisplayRenderNode(*this);
    RSPointLightManager::Instance(GetLogicalDisplayNodeId())->PrepareLight();
}

void RSLogicalDisplayRenderNode::Process(const std::shared_ptr<RSNodeVisitor>& visitor)
{
    if (!visitor) {
        return;
    }
    RSRenderNode::RenderTraceDebug();
    visitor->ProcessLogicalDisplayRenderNode(*this);
}

void RSLogicalDisplayRenderNode::UpdateRenderParams()
{
    auto logicalDisplayRenderParam = static_cast<RSLogicalDisplayRenderParams*>(stagingRenderParams_.get());
    if (logicalDisplayRenderParam == nullptr) {
        RS_LOGE("RSLogicalDisplayRenderNode::UpdateRenderParams logicalDisplayRenderParam is null");
        return;
    }
    logicalDisplayRenderParam->screenId_ = screenId_;
    logicalDisplayRenderParam->SetDisplayContentRect(contentRect_);
    logicalDisplayRenderParam->SetTopSurfaceOpaqueRects(std::move(topSurfaceOpaqueRects_));
    logicalDisplayRenderParam->screenRotation_ = GetScreenRotation();
    logicalDisplayRenderParam->nodeRotation_ = GetRotation();
    logicalDisplayRenderParam->displayMode_ = displayMode_;
    logicalDisplayRenderParam->specialLayerManager_ = specialLayerManager_;
    // Mute is an output property and must reach the render thread even when no mirror source
    // resolves.
    logicalDisplayRenderParam->virtualScreenMuteStatus_ = virtualScreenMuteStatus_;
    auto mirroredNode = GetMirrorSource().lock();
    if (mirroredNode) {
        logicalDisplayRenderParam->mirrorSourceDrawable_ = mirroredNode->GetRenderDrawable();
        logicalDisplayRenderParam->specialLayerManager_ = mirroredNode->GetSpecialLayerMgr();
        logicalDisplayRenderParam->SetMirrorSourceRotation(mirrorSourceRotation_);
    } else {
        logicalDisplayRenderParam->mirrorSourceDrawable_.reset();
    }
    logicalDisplayRenderParam->isSecurityDisplay_ = GetSecurityDisplay();
    logicalDisplayRenderParam->displaySpecialSurfaceChanged_ = displaySpecialSurfaceChanged_;
    logicalDisplayRenderParam->isSecurityExemption_ = isSecurityExemption_;
    logicalDisplayRenderParam->hasSecLayerInVisibleRect_ = hasSecLayerInVisibleRect_;
    logicalDisplayRenderParam->compositeType_ = compositeType_;
    logicalDisplayRenderParam->hasSecLayerInVisibleRectChanged_ = hasSecLayerInVisibleRectChanged_;
    logicalDisplayRenderParam->hasCaptureWindow_ = hasCaptureWindow_;
    logicalDisplayRenderParam->SetHasDstAlphaBlendModeNode(HasDstAlphaBlendModeNode());
    auto screenNode = GetParent().lock();
    auto screenDrawable = screenNode ? screenNode->GetRenderDrawable() : nullptr;
    logicalDisplayRenderParam->SetAncestorScreenDrawable(screenDrawable);
    logicalDisplayRenderParam->fixedWidth_ = fixedWidth_;
    logicalDisplayRenderParam->fixedHeight_ = fixedHeight_;
    logicalDisplayRenderParam->SetWindowRecordConfig(windowRecordConfig_);
    logicalDisplayRenderParam->SetOnVirtualScreen(IsOnVirtualScreen());
    ResolveWindowRecordSnapshot(*logicalDisplayRenderParam);
    auto& boundGeo = GetRenderProperties().GetBoundsGeometry();
    if (boundGeo) {
        logicalDisplayRenderParam->offsetX_ = boundGeo->GetX();
        logicalDisplayRenderParam->offsetY_ = boundGeo->GetY();
    }
    RSRenderNode::UpdateRenderParams();
}

Occlusion::Region RSLogicalDisplayRenderNode::GetTopSurfaceOpaqueRegion() const
{
    Occlusion::Region topSurfaceOpaqueRegion;
    for (const auto& rect : topSurfaceOpaqueRects_) {
        topSurfaceOpaqueRegion.OrSelf(rect);
    }
    return topSurfaceOpaqueRegion;
}

void RSLogicalDisplayRenderNode::SetBootAnimation(bool isBootAnimation)
{
    ROSEN_LOGD("SetBootAnimation:: id:%{public}" PRIu64 "isBootAnimation %{public}d",
        GetId(), isBootAnimation);
    isBootAnimation_ = isBootAnimation;
    if (auto parent = GetParent().lock()) {
        parent->SetBootAnimation(isBootAnimation);
    }
}

bool RSLogicalDisplayRenderNode::GetBootAnimation() const
{
    return isBootAnimation_;
}

void RSLogicalDisplayRenderNode::ClearModifiersByPid(pid_t pid)
{
    RS_LOGI("RSLogicalDisplayRenderNode::ClearModifiersByPid %{public}u", static_cast<uint32_t>(pid));
    for (uint16_t i = 0; i < ModifierNG::MODIFIER_TYPE_COUNT; i++) {
        ModifierNG::RSModifierType type = static_cast<ModifierNG::RSModifierType>(i);
        const ModifierNGContainer& slot = GetModifiersNG(type);
        if (slot.empty()) {
            continue;
        }
        for (auto& modifier : slot) {
            if (modifier && (ExtractPid(modifier->GetId()) == pid)) {
                RemoveModifier(type, modifier->GetId());
            }
        }
    }
}

void RSLogicalDisplayRenderNode::SetIsOnTheTree(bool flag, NodeId instanceRootNodeId, NodeId firstLevelNodeId,
    NodeId uifirstRootNodeId, NodeId screenNodeId, NodeId logicalDisplayNodeId)
{
    RSRenderNode::SetIsOnTheTree(flag, instanceRootNodeId, firstLevelNodeId, uifirstRootNodeId, screenNodeId, GetId());
}

void RSLogicalDisplayRenderNode::SetWindowContainer(std::shared_ptr<RSBaseRenderNode> container)
{
    if (auto oldContainer = std::exchange(windowContainer_, container)) {
        if (container) {
            RS_LOGD_IF(DEBUG_NODE, "RSLogicalDisplayRenderNode::SetWindowContainer oldContainer: %{public}" PRIu64
                ", newContainer: %{public}" PRIu64, oldContainer->GetId(), container->GetId());
        } else {
            RS_LOGD_IF(DEBUG_NODE, "RSLogicalDisplayRenderNode::SetWindowContainer oldContainer: %{public}" PRIu64,
                oldContainer->GetId());
        }
    }
}

std::shared_ptr<RSBaseRenderNode> RSLogicalDisplayRenderNode::GetWindowContainer() const
{
    return windowContainer_;
}

bool RSLogicalDisplayRenderNode::IsOnlyHDRAnimation()
{
    const auto& modifiers = GetModifiersNG(ModifierNG::RSModifierType::HDR_BRIGHTNESS);
    if (modifiers.empty()) {
        return false;
    }
    if (!GetAnimationManager()) {
        return false;
    }
    const auto& animationsMap = GetAnimationManager()->GetAnimations();
    for (const auto& modifier : modifiers) {
        if (!modifier) {
            continue;
        }
        auto hdrBrightnessFactor = modifier->GetProperty(ModifierNG::RSPropertyType::HDR_BRIGHTNESS_FACTOR);
        if (!hdrBrightnessFactor) {
            continue;
        }
        PropertyId id = hdrBrightnessFactor->GetId();
        for (const auto& [_, animation] : animationsMap) {
            if (!animation) {
                continue;
            }
            if (animation->GetPropertyId() != id) {
                return false;
            }
        }
        RS_TRACE_NAME_FMT("RSLogicalDisplayRenderNode::IsOnlyHDRAnimation return true");
        return true;
    }
    return false;
}

void RSLogicalDisplayRenderNode::SetScreenSwitchFinishTask(ScreenSwitchFinishTask task)
{
    screenSwitchFinishTask_ = task;
}

void RSLogicalDisplayRenderNode::NotifyScreenSwitchFinish(ScreenId id)
{
    if (screenSwitchFinishTask_ && id != INVALID_SCREEN_ID) {
        screenSwitchFinishTask_(id);
        ROSEN_LOGI("RSLogicalDisplayRenderNode::NotifyScreenSwitchFinish ScreenId: %{public}" PRIu64, id);
        RS_TRACE_NAME_FMT("NotifyScreenSwitchFinish");
    }
}

ScreenRotation RSLogicalDisplayRenderNode::GetRotation() const
{
    auto& boundsGeoPtr = (GetRenderProperties().GetBoundsGeometry());
    if (boundsGeoPtr == nullptr) {
        return ScreenRotation::ROTATION_0;
    }
    // -90.0f: convert rotation degree to 4 enum values
    return static_cast<ScreenRotation>(static_cast<int32_t>(std::roundf(boundsGeoPtr->GetRotation() / -90.0f)) % 4);
}

bool RSLogicalDisplayRenderNode::IsRotationChanged() const
{
    auto& boundsGeoPtr = (GetRenderProperties().GetBoundsGeometry());
    if (boundsGeoPtr == nullptr) {
        return false;
    }
    // boundsGeoPtr->IsNeedClientCompose() return false if rotation degree is times of 90
    // which means rotation is end.
    bool isRotationEnd = !boundsGeoPtr->IsNeedClientCompose();
    return !(ROSEN_EQ(boundsGeoPtr->GetRotation(), lastRotation_) && isRotationEnd);
}

void RSLogicalDisplayRenderNode::UpdateRotation()
{
#ifdef RS_ENABLE_GPU
    auto displayParams = static_cast<RSLogicalDisplayRenderParams*>(stagingRenderParams_.get());
    if (displayParams == nullptr) {
        RS_LOGE("%{public}s displayParams is nullptr", __func__);
        return;
    }
    AddToPendingSyncList();

    auto& boundsGeoPtr = (GetRenderProperties().GetBoundsGeometry());
    if (boundsGeoPtr == nullptr) {
        return;
    }
    lastRotationChanged_ = IsRotationChanged();
    lastRotation_ = boundsGeoPtr->GetRotation();
    preRotationStatus_ = curRotationStatus_;
    curRotationStatus_ = IsRotationChanged();
    displayParams->SetRotationChanged(curRotationStatus_);
#endif
}

bool RSLogicalDisplayRenderNode::IsLastRotationChanged() const
{
    return lastRotationChanged_;
}

bool RSLogicalDisplayRenderNode::GetPreRotationStatus() const
{
    return preRotationStatus_;
}

bool RSLogicalDisplayRenderNode::GetCurRotationStatus() const
{
    return curRotationStatus_;
}

void RSLogicalDisplayRenderNode::UpdateOffscreenRenderParams(bool needOffscreen)
{
    auto displayParams = static_cast<RSLogicalDisplayRenderParams*>(stagingRenderParams_.get());
    if (displayParams == nullptr) {
        RS_LOGE("RSLogicalDisplayRenderNode::UpdateOffscreenRenderParams displayParams is null");
        return;
    }
    displayParams->SetNeedOffscreen(needOffscreen);
}

void RSLogicalDisplayRenderNode::SetSecurityDisplay(bool isSecurityDisplay)
{
    isSecurityDisplay_ = isSecurityDisplay;
}

bool RSLogicalDisplayRenderNode::GetSecurityDisplay() const
{
    return isSecurityDisplay_;
}

void RSLogicalDisplayRenderNode::SetMirrorSource(SharedPtr node)
{
    if (displayMode_ != DisplayMode::MIRROR || node == nullptr) {
        return;
    }
    mirrorSource_ = node;
}

void RSLogicalDisplayRenderNode::ResetMirrorSource()
{
    mirrorSource_.reset();
}

RSLogicalDisplayRenderNode::WeakPtr RSLogicalDisplayRenderNode::GetMirrorSource() const
{
    return mirrorSource_;
}

void RSLogicalDisplayRenderNode::SetDisplayMode(DisplayMode displayMode)
{
    displayMode_ = displayMode;

    RS_TRACE_NAME_FMT("RSLogicalDisplayRenderNode::%s, nodeId[%" PRIu64 "], displayMode[%d]", __func__, GetId(),
        static_cast<int>(displayMode_));

    RS_LOGI("RSLogicalDisplayRenderNode::%{public}s, nodeId[%{public}" PRIu64 "], displayMode[%{public}d]", __func__,
        GetId(), static_cast<int>(displayMode_));
}

DisplayMode RSLogicalDisplayRenderNode::GetDisplayMode() const
{
    return displayMode_;
}

bool RSLogicalDisplayRenderNode::IsMirrorDisplay() const
{
    return displayMode_ == DisplayMode::MIRROR;
}

void RSLogicalDisplayRenderNode::SetVirtualScreenMuteStatus(bool virtualScreenMuteStatus)
{
    virtualScreenMuteStatus_ = virtualScreenMuteStatus;
}

bool RSLogicalDisplayRenderNode::GetVirtualScreenMuteStatus() const
{
    return virtualScreenMuteStatus_;
}

void RSLogicalDisplayRenderNode::SetDisplaySpecialSurfaceChanged(bool displaySpecialSurfaceChanged)
{
    displaySpecialSurfaceChanged_ = displaySpecialSurfaceChanged;
}

RSSpecialLayerManager& RSLogicalDisplayRenderNode::GetMultableSpecialLayerMgr()
{
    return specialLayerManager_;
}

const RSSpecialLayerManager& RSLogicalDisplayRenderNode::GetSpecialLayerMgr() const
{
    return specialLayerManager_;
}

void RSLogicalDisplayRenderNode::AddSecurityLayer(NodeId id)
{
    securityLayerList_.emplace_back(id);
}

void RSLogicalDisplayRenderNode::ClearSecurityLayerList()
{
    securityLayerList_.clear();
}

const std::vector<NodeId>& RSLogicalDisplayRenderNode::GetSecurityLayerList()
{
    return securityLayerList_;
}

void RSLogicalDisplayRenderNode::AddSecurityVisibleLayer(NodeId id)
{
    securityVisibleLayerList_.emplace_back(id);
}

void RSLogicalDisplayRenderNode::ClearSecurityVisibleLayerList()
{
    securityVisibleLayerList_.clear();
}

const std::vector<NodeId>& RSLogicalDisplayRenderNode::GetSecurityVisibleLayerList()
{
    return securityVisibleLayerList_;
}

void RSLogicalDisplayRenderNode::SetSecurityExemption(bool isSecurityExemption)
{
    isSecurityExemption_ = isSecurityExemption;
}

bool RSLogicalDisplayRenderNode::GetSecurityExemption() const
{
    return isSecurityExemption_;
}

void RSLogicalDisplayRenderNode::SetHasSecLayerInVisibleRect(bool hasSecLayer)
{
    bool lastHasSecLayerInVisibleRect = hasSecLayerInVisibleRect_;
    hasSecLayerInVisibleRect_ = hasSecLayer;
    hasSecLayerInVisibleRectChanged_ =
        lastHasSecLayerInVisibleRect != hasSecLayerInVisibleRect_;
}

CompositeType RSLogicalDisplayRenderNode::GetCompositeType() const
{
    return compositeType_;
}

void RSLogicalDisplayRenderNode::SetCompositeType(CompositeType type)
{
    compositeType_ = type;
}

void RSLogicalDisplayRenderNode::UpdateFixedSize()
{
    auto& boundGeo = GetRenderProperties().GetBoundsGeometry();
    fixedWidth_ = boundGeo->GetWidth();
    fixedHeight_ = boundGeo->GetHeight();
    auto rotation = GetRotation();
    if (rotation == ScreenRotation::ROTATION_90 ||
        rotation == ScreenRotation::ROTATION_270) {
        std::swap(fixedWidth_, fixedHeight_);
    }
}

float RSLogicalDisplayRenderNode::GetFixedWidth() const
{
    return fixedWidth_;
}

float RSLogicalDisplayRenderNode::GetFixedHeight() const
{
    return fixedHeight_;
}

bool RSLogicalDisplayRenderNode::HasNonlinearBlendMode(int blendMode)
{
    return IsInBlendModeGroup(blendMode, NonlinearBlendModes);
}

bool RSLogicalDisplayRenderNode::HasChildBlendMode(int blendMode)
{
    return IsInBlendModeGroup(blendMode, ChildBlendModes);
}

bool RSLogicalDisplayRenderNode::HasEmptyBlendMode(int blendMode)
{
    return IsInBlendModeGroup(blendMode, EmptyBlendModes);
}

bool RSLogicalDisplayRenderNode::HasParentBlendMode(int blendMode)
{
    return IsInBlendModeGroup(blendMode, ParentBlendModes);
}

void RSLogicalDisplayRenderNode::IncreaseBlendModeNode(NodeId id)
{
    blendModeNodeMap_[id]++;
}

void RSLogicalDisplayRenderNode::RemoveBlendModeNode(NodeId id)
{
    auto it = blendModeNodeMap_.find(id);
    bool needErase = it != blendModeNodeMap_.end();
    // directly remove id in map
    if (needErase) {
        blendModeNodeMap_.erase(it);
    }
}

bool RSLogicalDisplayRenderNode::HasDstAlphaBlendModeNode() const
{
    return !blendModeNodeMap_.empty();
}

bool RSLogicalDisplayRenderNode::CheckAncestorChildBlendMode(
    int blendMode, int currentBlendMode, bool IsEmptyBlendMode, bool IsParentBlendMode)
{
    if (blendMode == static_cast<int>(RSColorBlendMode::NONE)) {
        bool isEmpty = HasEmptyBlendMode(currentBlendMode) || IsEmptyBlendMode;
        if (isEmpty) {
            return true;
        }
    }
    bool isParent = HasParentBlendMode(currentBlendMode) || IsParentBlendMode;
    if (!isParent) {
        return false;
    }
    return HasChildBlendMode(blendMode);
}

} // namespace OHOS::Rosen
