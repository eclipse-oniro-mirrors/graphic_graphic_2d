/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "rsdisplaynode_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <securec.h>

#include "common/rs_common_def.h"
#include "pipeline/rs_node_map.h"
#include "transaction/rs_transaction_proxy.h"
#include "ui/rs_display_node.h"

namespace OHOS {
namespace Rosen {
namespace {
const uint8_t* DATA = nullptr;
size_t g_size = 0;
size_t g_pos;

void FlushCommands()
{
    auto proxy = RSTransactionProxy::GetInstance();
    if (proxy != nullptr) {
        proxy->FlushImplicitTransaction();
    }
}

void UnregisterNode(const RSDisplayNode::SharedPtr& node)
{
    if (node != nullptr) {
        RSNodeMap::MutableInstance().UnregisterNode(node->GetId());
    }
}

/*
 * describe: get data from outside untrusted data(DATA) which size is according to sizeof(T)
 * tips: only support basic type
 */
template<class T>
T GetData()
{
    T object {};
    size_t objectSize = sizeof(object);
    if (DATA == nullptr || objectSize > g_size - g_pos) {
        return object;
    }
    errno_t ret = memcpy_s(&object, objectSize, DATA + g_pos, objectSize);
    if (ret != EOK) {
        return {};
    }
    g_pos += objectSize;
    return object;
}

RSWindowRecordConfig GetWindowRecordConfigFromData()
{
    RSWindowRecordConfig recordConfig;
    // Map one byte onto every declared fit without casting arbitrary enum values.
    const uint8_t renderFitBits = GetData<uint8_t>();
    constexpr uint8_t fitCount = static_cast<uint8_t>(WindowRecordFit::STRETCH) + 1;
    recordConfig.renderFit = static_cast<WindowRecordFit>(renderFitBits % fitCount);
    // Bounded id count; includes the over-cap MAX_WINDOW_RECORD_SURFACE_NUM + 1 value.
    size_t idCount = GetData<uint16_t>() % (MAX_WINDOW_RECORD_SURFACE_NUM + 2);
    for (size_t i = 0; i < idCount; ++i) {
        recordConfig.surfaceNodeIds.push_back(GetData<NodeId>());
    }
    // The second (non-bbox) list is bounded by the same per-list cap.
    size_t nonBboxIdCount = GetData<uint16_t>() % (MAX_WINDOW_RECORD_SURFACE_NUM + 2);
    for (size_t i = 0; i < nonBboxIdCount; ++i) {
        recordConfig.nonBboxSurfaceNodeIds.push_back(GetData<NodeId>());
    }
    return recordConfig;
}

inline RSDisplayNodeConfig GetRSDisplayNodeConfigFromData()
{
    uint64_t screenId = GetData<uint64_t>();
    uint8_t displayModeVal = GetData<uint8_t>();
    DisplayMode displayMode = static_cast<DisplayMode>(displayModeVal);
    NodeId mirrorNodeId = GetData<uint64_t>();
    bool isSync = GetData<bool>();
    uint32_t mirrorSourceRotation = GetData<uint32_t>();
    float positionZ = GetData<float>();

    RSDisplayNodeConfig config = { screenId, displayMode, mirrorNodeId, isSync, mirrorSourceRotation, positionZ };
    return config;
}
} // namespace

bool Init(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    FlushCommands();
    DATA = data;
    g_size = size;
    g_pos = 0;
    return true;
}

bool DoCreate()
{
    // test
    RSDisplayNodeConfig config = GetRSDisplayNodeConfigFromData();
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoMarshalling()
{
    // test
    RSDisplayNodeConfig config = GetRSDisplayNodeConfigFromData();
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    Parcel parcel;
    displayNode->Marshalling(parcel);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoUnmarshalling()
{
    // test
    RSDisplayNodeConfig config = GetRSDisplayNodeConfigFromData();
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    Parcel parcel;
    parcel.WriteUint64(GetData<uint64_t>());
    parcel.WriteUint64(GetData<uint64_t>());
    parcel.WriteUint8(GetData<uint8_t>());
    auto unmarshalledNode = displayNode->Unmarshalling(parcel);
    UnregisterNode(unmarshalledNode);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetScreenId()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    uint64_t screenId = GetData<uint64_t>();
    displayNode->SetScreenId(screenId);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetSecurityDisplay()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    bool isSecurityDisplay = GetData<bool>();
    displayNode->SetSecurityDisplay(isSecurityDisplay);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetScreenRotation()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    uint32_t rotation = GetData<uint32_t>();
    displayNode->SetScreenRotation(rotation);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetDisplayMode()
{
    // test
    RSDisplayNodeConfig config = GetRSDisplayNodeConfigFromData();
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    RSDisplayNodeConfig config2 = GetRSDisplayNodeConfigFromData();
    displayNode->SetDisplayNodeConfig(config2);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetBootAnimation()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    bool isBootAnimation = GetData<bool>();
    displayNode->SetBootAnimation(isBootAnimation);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoCreateNode()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    RSDisplayNodeConfig config2;
    NodeId nodeId = GetData<NodeId>();
    displayNode->CreateDisplayNode(config2, nodeId);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetVirtualScreenMuteStatus()
{
    // test
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    bool muteStatus = GetData<bool>();
    displayNode->SetVirtualScreenMuteStatus(muteStatus);

    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}

bool DoSetWindowRecordConfig()
{
    RSDisplayNodeConfig config;
    RSDisplayNode::SharedPtr displayNode = RSDisplayNode::Create(config);
    if (!displayNode) {
        return false;
    }
    RSWindowRecordConfig recordConfig = GetWindowRecordConfigFromData();
    displayNode->SetWindowRecordConfig(recordConfig);
    UnregisterNode(displayNode);
    FlushCommands();
    return true;
}
} // namespace Rosen
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!OHOS::Rosen::Init(data, size)) {
        return -1;
    }

    /* Run your code on data */
    OHOS::Rosen::DoCreate();
    OHOS::Rosen::DoMarshalling();
    OHOS::Rosen::DoUnmarshalling();
    OHOS::Rosen::DoSetScreenId();
    OHOS::Rosen::DoSetSecurityDisplay();
    OHOS::Rosen::DoSetScreenRotation();
    OHOS::Rosen::DoSetDisplayMode();
    OHOS::Rosen::DoSetBootAnimation();
    OHOS::Rosen::DoCreateNode();
    OHOS::Rosen::DoSetVirtualScreenMuteStatus();
    OHOS::Rosen::DoSetWindowRecordConfig();
    return 0;
}
