/*
 * Copyright (c) 2024 HUA[REPLACED] Device Co., Ltd.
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

#include "rsuidirector_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <securec.h>
#include <system_error>

#include "animation/rs_render_animation.h"
#include "modifier/rs_modifier_manager.h"
#include "transaction/rs_interfaces.h"
#include "ui/rs_canvas_node.h"
#include "ui/rs_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_root_node.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_context_manager.h"
#include "ui/rs_ui_director.h"

namespace OHOS {
namespace Rosen {
namespace {
const uint8_t DO_CREATE = 0;
const uint8_t DO_GO_BACKGROUND = 1;
const uint8_t DO_GO_FOREGROUND = 2;
const uint8_t DO_DESTROY = 4;
const uint8_t DO_SET_RS_SURFACE_NODE = 5;
const uint8_t SET_ABILITY_BG_ALPHA = 6;
const uint8_t DO_SET_RT_RENDER_FORCED = 7;
const uint8_t DO_SET_CONTAINER_WINDOW = 8;
const uint8_t DO_SET_FLUSH_EMPTY_CALLBACK = 9;
const uint8_t DO_SET_ROOT = 10;
const uint8_t DO_SET_UI_TASK_RUNNER = 11;
const uint8_t DO_SEND_MESSAGES = 12;
const uint8_t DO_SET_TIMESTAMP = 13;
const uint8_t DO_SET_CACHE_DIR = 14;
const uint8_t DO_FLUSH_ANIMATION = 15;
const uint8_t DO_FLUSH_MODIFIER = 16;
const uint8_t DO_HAS_UI_ANIMATION = 17;
const uint8_t DO_FLUSH_ANIMATION_START_TIME = 18;
const uint8_t DO_SET_APP_FREEZE = 19;
const uint8_t DO_SET_REQUEST_VSYNCCALLBACK = 20;
const uint8_t DO_POST_FRAME_RATE_TASK = 21;
const uint8_t DO_GET_CURRENT_REFRESH_RATE_MODE = 22;
const uint8_t DO_GET_ANIMATE_EXPECTED_RATE = 23;
const uint8_t DO_ATTACH_SURFACE = 24;
const uint8_t DO_RECV_MESSAGES_001 = 25;
const uint8_t DO_RECV_MESSAGES_002 = 26;
const uint8_t DO_PROCESS_MESSAGES = 27;
const uint8_t DO_ANIMATION_CALLBACK_PROCESSOR = 28;
const uint8_t DO_POST_TASK = 29;
const uint8_t DO_HAS_FIRST_FRAME_ANIMATION = 30;
const uint8_t DO_HAS_UI_RUNNING_ANIMATION = 31;
const uint8_t DO_GET_INDEX = 32;
const uint8_t DO_DUMP_NODE_TREE_PROCESSOR = 33;
const uint8_t DO_POST_DELAY_TASK = 34;
const uint8_t DO_SEND_MESSAGES_001 = 41;
const uint8_t DO_SEND_MESSAGES_002 = 42;
const uint8_t DO_PROCESS_MESSAGES_001 = 43;
const uint8_t DO_PROCESS_MESSAGES_002 = 44;
const uint8_t DO_PROCESS_MESSAGES_003 = 45;
const uint8_t TARGET_SIZE = 46;

const uint8_t* g_data = nullptr;
size_t g_size = 0;
size_t g_pos;

template<class T>
T GetData()
{
    T object {};
    size_t objectSize = sizeof(object);
    if (g_data == nullptr || objectSize > g_size - g_pos) {
        return object;
    }
    errno_t ret = memcpy_s(&object, objectSize, g_data + g_pos, objectSize);
    if (ret != EOK) {
        return {};
    }
    g_pos += objectSize;
    return object;
}

std::shared_ptr<RSUIDirector> CreateRSUIDirector()
{
    sptr<IRemoteObject> connectToRender = nullptr;
    std::shared_ptr<RSUIDirector> rsUiDirector = nullptr;
    rsUiDirector = OHOS::Rosen::RSUIDirector::Create(connectToRender, nullptr);
    return rsUiDirector;
}

bool Init(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return false;
    }

    g_data = data;
    g_size = size;
    g_pos = 0;
    return true;
}
} // namespace

bool DoCreate()
{
    // test
    CreateRSUIDirector();
    return true;
}

bool DoGoBackground()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    bool isTextureExport = GetData<bool>();
    director->GoBackground(isTextureExport);
    return true;
}

bool DoGoForeground()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    bool isTextureExport = GetData<bool>();
    director->GoForeground(isTextureExport);
    return true;
}

bool DoDestroy()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    bool isTextureExport = GetData<bool>();
    director->Destroy(isTextureExport);
    return true;
}

bool DoSetRSSurfaceNode()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    RSSurfaceNodeConfig config;
    RSSurfaceNode::SharedPtr surfaceNode = RSSurfaceNode::Create(config);
    director->SetRSSurfaceNode(surfaceNode);
    return true;
}

bool DoSetAbilityBGAlpha()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    RSSurfaceNodeConfig config;
    RSSurfaceNode::SharedPtr surfaceNode = RSSurfaceNode::Create(config);
    director->SetRSSurfaceNode(surfaceNode);
    uint8_t alpha = GetData<uint8_t>();
    director->SetAbilityBGAlpha(alpha);
    return true;
}

bool DoSetRTRenderForced()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    bool isRenderForced = GetData<bool>();
    director->SetRTRenderForced(isRenderForced);
    return true;
}

bool DoSetContainerWindow()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    RSSurfaceNodeConfig config;
    RSSurfaceNode::SharedPtr surfaceNode = RSSurfaceNode::Create(config);
    director->SetRSSurfaceNode(surfaceNode);
    bool hasContainerWindow = GetData<bool>();
    RRect rrect = GetData<RRect>();
    director->SetContainerWindow(hasContainerWindow, rrect);
    return true;
}

bool DoSetFlushEmptyCallback()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    FlushEmptyCallback flushEmptyCallback;
    director->SetFlushEmptyCallback(flushEmptyCallback);
    return true;
}

bool DoSetRoot()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    NodeId root = GetData<NodeId>();
    //std::shared_ptr<RSNode> rootNode;
    director->SetRoot(root);
    return true;
}

bool DoSetUITaskRunner()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->SetUITaskRunner([&](const std::function<void()>& task, uint32_t delay) {});
    return true;
}

bool DoSendMessages()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->SendMessages();
    return true;
}

bool DoSendMessages001()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    const std::function<void()>& callback = []() {
        std::cout << "for test" << std::endl;
    };
    director->SendMessages(callback);
    return true;
}

bool DoSendMessages002()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->SendMessages(nullptr);
    return true;
}

bool DoSetTimeStamp()
{
   // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    uint64_t timeStamp = GetData<uint64_t>();
    std::string cacheFilePath = "test";
    director->SetTimeStamp(timeStamp, cacheFilePath);
    return true;
}

bool DoSetCacheDir()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    std::string cacheFilePath = "test";
    director->SetCacheDir(cacheFilePath);
    return true;
}

bool DoFlushAnimation()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    uint64_t timeStamp = GetData<uint64_t>();
    uint64_t vsyncPeriod = GetData<uint64_t>();
    director->FlushAnimation(timeStamp, vsyncPeriod);
    return true;
}

bool DoFlushModifier()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->FlushModifier();
    return true;
}

bool DoHasUIAnimation()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->HasUIRunningAnimation();
    return true;
}

bool DoFlushAnimationStartTime()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    uint64_t timeStamp = GetData<uint64_t>();
    director->FlushAnimationStartTime(timeStamp);
    return true;
}

bool DoSetAppFreeze()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    bool isAppFreeze = GetData<bool>();
    director->SetAppFreeze(isAppFreeze);
    return true;
}

bool DoSetRequestVsyncCallback()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    const std::function<void()>& callback = []() {
        std::cout << "for test" << std::endl;
    };
    director->SetRequestVsyncCallback(callback);
    return true;
}

bool DoPostFrameRateTask()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    const std::function<void()>& task = []() {
        std::cout << "for test" << std::endl;
    };
    director->PostFrameRateTask(task);
    return true;
}

bool DoGetCurrentRefreshRateMode()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->GetCurrentRefreshRateMode();
    return true;
}

bool DoGetAnimateExpectedRate()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->GetAnimateExpectedRate();
    return true;
}

bool DoAttachSurface()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->AttachSurface();
    return true;
}

bool DoRecvMessages001()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->RecvMessages();
    return true;
}

bool DoRecvMessages002()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    std::shared_ptr<RSTransactionData> cmds = std::make_shared<RSTransactionData>();
    NodeId id = GetData<NodeId>();
    std::unique_ptr<RSCommand> command =
        std::make_unique<RSAnimationCallback>(1, 1, 1, AnimationCallbackEvent::FINISHED);
    cmds->AddCommand(command, id, FollowType::FOLLOW_TO_SELF);
    director->RecvMessages(cmds);
    return true;
}

bool DoProcessMessages()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    std::shared_ptr<RSTransactionData> cmds = std::make_shared<RSTransactionData>();
    director->ProcessMessages(cmds);
    return true;
}

bool DoProcessMessages001()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    std::shared_ptr<RSTransactionData> cmds = std::make_shared<RSTransactionData>();
    NodeId id = GetData<NodeId>();
    std::unique_ptr<RSCommand> command =
        std::make_unique<RSAnimationCallback>(1, 1, 1, AnimationCallbackEvent::FINISHED);
    cmds->AddCommand(command, id, FollowType::FOLLOW_TO_SELF);
    director->ProcessMessages(cmds);
    return true;
}

bool DoProcessMessages002()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    auto uiContext = director->GetRSUIContext();
    std::map<uint64_t, std::vector<std::unique_ptr<RSCommand>>> cmdMap;
    std::vector<std::unique_ptr<RSCommand>> cmdList;
    uint64_t token = uiContext ? uiContext->GetToken() : GetData<uint64_t>();
    NodeId id = GetData<NodeId>();
    std::unique_ptr<RSCommand> command =
        std::make_unique<RSAnimationCallback>(id, 1, token, AnimationCallbackEvent::FINISHED);
    cmdList.push_back(std::move(command));
    cmdMap[token] = std::move(cmdList);
    director->ProcessUIContextMessages(cmdMap, 1);
    return true;
}

bool DoProcessMessages003()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    std::map<int32_t, std::vector<std::unique_ptr<RSCommand>>> cmdMap;
    std::vector<std::unique_ptr<RSCommand>> cmdList;
    int32_t instanceId = GetData<int32_t>();
    NodeId id = GetData<NodeId>();
    std::unique_ptr<RSCommand> command =
        std::make_unique<RSAnimationCallback>(id, 1, 0, AnimationCallbackEvent::FINISHED);
    cmdList.push_back(std::move(command));
    cmdMap[instanceId] = std::move(cmdList);
    director->ProcessInstanceMessages(cmdMap, 1);
    return true;
}

bool DoAnimationCallbackProcessor()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    RSSurfaceNodeConfig config;
    RSSurfaceNode::SharedPtr surfaceNode = RSSurfaceNode::Create(config);
    director->SetRSSurfaceNode(surfaceNode);
    NodeId nodeId = GetData<NodeId>();
    AnimationId animId = GetData<AnimationId>();
    uint64_t token = GetData<uint64_t>();
    AnimationCallbackEvent event = GetData<AnimationCallbackEvent>();
    director->AnimationCallbackProcessor(nodeId, animId, token, event);
    return true;
}

bool DoPostTask()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    const std::function<void()>& task = []() {
        std::cout << "for test" << std::endl;
    };
    director->PostTask(task);
    return true;
}

bool DoHasFirstFrameAnimation()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->HasFirstFrameAnimation();
    return true;
}

bool DoHasUIRunningAnimation()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->HasUIRunningAnimation();
    return true;
}

bool DoGetIndex()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    director->GetIndex();
    return true;
}

bool DoDumpNodeTreeProcessor()
{
    // test
    NodeId nodeId = GetData<NodeId>();
    pid_t pid = GetData<pid_t>();
    uint32_t taskId = GetData<uint32_t>();
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    auto uiContext = director->GetRSUIContext();
    auto token = uiContext ? uiContext->GetToken() : GetData<uint64_t>();
    director->DumpNodeTreeProcessor(nodeId, pid, token, taskId);
    return true;
}

bool DoPostDelayTask()
{
    // test
    std::shared_ptr<RSUIDirector> director = CreateRSUIDirector();
    if (director == nullptr) {
        return true;
    }
    const std::function<void()>& task = []() {
        std::cout << "for test" << std::endl;
    };
    uint32_t delay = GetData<uint32_t>();
    int32_t instanceId = GetData<int32_t>();
    director->PostDelayTask(task, delay, instanceId);
    return true;
}
} // namespace Rosen
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    if (!OHOS::Rosen::Init(data, size)) {
        return 0;
    }
    uint8_t tarpos = OHOS::Rosen::GetData<uint8_t>() % OHOS::Rosen::TARGET_SIZE;
    switch (tarpos) {
        case OHOS::Rosen::DO_CREATE:
            OHOS::Rosen::DoCreate();
            break;
        case OHOS::Rosen::DO_GO_BACKGROUND:
            OHOS::Rosen::DoGoBackground();
            break;
        case OHOS::Rosen::DO_GO_FOREGROUND:
            OHOS::Rosen::DoGoForeground();
            break;
        case OHOS::Rosen::DO_DESTROY:
            OHOS::Rosen::DoDestroy();
            break;
        case OHOS::Rosen::DO_SET_RS_SURFACE_NODE:
            OHOS::Rosen::DoSetRSSurfaceNode();
            break;
        case OHOS::Rosen::SET_ABILITY_BG_ALPHA:
            OHOS::Rosen::DoSetAbilityBGAlpha();
            break;
        case OHOS::Rosen::DO_SET_RT_RENDER_FORCED:
            OHOS::Rosen::DoSetRTRenderForced();
            break;
        case OHOS::Rosen::DO_SET_CONTAINER_WINDOW:
            OHOS::Rosen::DoSetContainerWindow();
            break;
        case OHOS::Rosen::DO_SET_FLUSH_EMPTY_CALLBACK:
            OHOS::Rosen::DoSetFlushEmptyCallback();
            break;
        case OHOS::Rosen::DO_SET_ROOT:
            OHOS::Rosen::DoSetRoot();
            break;
        case OHOS::Rosen::DO_SET_UI_TASK_RUNNER:
            OHOS::Rosen::DoSetUITaskRunner();
            break;
        case OHOS::Rosen::DO_SEND_MESSAGES:
            OHOS::Rosen::DoSendMessages();
            break;
        case OHOS::Rosen::DO_SET_TIMESTAMP:
            OHOS::Rosen::DoSetTimeStamp();
            break;
        case OHOS::Rosen::DO_SET_CACHE_DIR:
            OHOS::Rosen::DoSetCacheDir();
            break;
        case OHOS::Rosen::DO_FLUSH_ANIMATION:
            OHOS::Rosen::DoFlushAnimation();
            break;
        case OHOS::Rosen::DO_FLUSH_MODIFIER:
            OHOS::Rosen::DoFlushModifier();
            break;
        case OHOS::Rosen::DO_HAS_UI_ANIMATION:
            OHOS::Rosen::DoHasUIAnimation();
            break;
        case OHOS::Rosen::DO_FLUSH_ANIMATION_START_TIME:
            OHOS::Rosen::DoFlushAnimationStartTime();
            break;
        case OHOS::Rosen::DO_SET_APP_FREEZE:
            OHOS::Rosen::DoSetAppFreeze();
            break;
        case OHOS::Rosen::DO_SET_REQUEST_VSYNCCALLBACK:
            OHOS::Rosen::DoSetRequestVsyncCallback();
            break;
        case OHOS::Rosen::DO_POST_FRAME_RATE_TASK:
            OHOS::Rosen::DoPostFrameRateTask();
            break;
        case OHOS::Rosen::DO_GET_CURRENT_REFRESH_RATE_MODE:
            OHOS::Rosen::DoGetCurrentRefreshRateMode();
            break;
        case OHOS::Rosen::DO_GET_ANIMATE_EXPECTED_RATE:
            OHOS::Rosen::DoGetAnimateExpectedRate();
            break;
        case OHOS::Rosen::DO_ATTACH_SURFACE:
            OHOS::Rosen::DoAttachSurface();
            break;
        case OHOS::Rosen::DO_RECV_MESSAGES_001:
            OHOS::Rosen::DoRecvMessages001();
            break;
        case OHOS::Rosen::DO_RECV_MESSAGES_002:
            OHOS::Rosen::DoRecvMessages002();
            break;
        case OHOS::Rosen::DO_PROCESS_MESSAGES:
            OHOS::Rosen::DoProcessMessages();
            break;
        case OHOS::Rosen::DO_ANIMATION_CALLBACK_PROCESSOR:
            OHOS::Rosen::DoAnimationCallbackProcessor();
            break;
        case OHOS::Rosen::DO_POST_TASK:
            OHOS::Rosen::DoPostTask();
            break;
        case OHOS::Rosen::DO_HAS_FIRST_FRAME_ANIMATION:
            OHOS::Rosen::DoHasFirstFrameAnimation();
            break;
        case OHOS::Rosen::DO_HAS_UI_RUNNING_ANIMATION:
            OHOS::Rosen::DoHasUIRunningAnimation();
            break;
        case OHOS::Rosen::DO_GET_INDEX:
            OHOS::Rosen::DoGetIndex();
            break;
        case OHOS::Rosen::DO_DUMP_NODE_TREE_PROCESSOR:
            OHOS::Rosen::DoDumpNodeTreeProcessor();
            break;
        case OHOS::Rosen::DO_POST_DELAY_TASK:
            OHOS::Rosen::DoPostDelayTask();
            break;
        case OHOS::Rosen::DO_SEND_MESSAGES_001:
            OHOS::Rosen::DoSendMessages001();
            break;
        case OHOS::Rosen::DO_SEND_MESSAGES_002:
            OHOS::Rosen::DoSendMessages002();
            break;
        case OHOS::Rosen::DO_PROCESS_MESSAGES_001:
            OHOS::Rosen::DoProcessMessages001();
            break;
        case OHOS::Rosen::DO_PROCESS_MESSAGES_002:
            OHOS::Rosen::DoProcessMessages002();
            break;
        case OHOS::Rosen::DO_PROCESS_MESSAGES_003:
            OHOS::Rosen::DoProcessMessages003();
            break;
        default:
            return -1;
    }
    return 0;
}