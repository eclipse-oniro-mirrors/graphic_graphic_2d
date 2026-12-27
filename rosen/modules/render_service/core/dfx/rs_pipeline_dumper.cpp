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
#include "rs_pipeline_dumper.h"

#include <functional>
#include <iservice_registry.h>
#include <malloc.h>
#include <map>
#include <memory>
#include <parameters.h>
#include <platform/common/rs_log.h>
#include "platform/common/rs_system_properties.h"
#include <string>
#include <system_ability_definition.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "securec.h"

#include "hgm_core.h"
#include "memory/rs_memory_manager.h"
#include "parameter.h"
#include "pipeline/main_thread/rs_main_thread.h"
#include "pipeline/rs_render_node_gc.h"
#include "pipeline/rs_render_node_map.h"
#include "pipeline/rs_scb_node_memory_pool.h"
#include "pipeline/rs_ui_render_director.h"
#include "rs_profiler.h"
#include "vsync_generator.h"
#include "rs_trace.h"
#include "ge_mesa_blur_shader_filter.h"

#include "pipeline/rs_surface_render_node.h"
#include "pipeline/rs_canvas_drawing_render_node.h"
#include "system/rs_system_parameters.h"
#include "gfx/fps_info/rs_surface_fps_manager.h"
#include "dfx/rs_pipeline_dump_manager.h"
#include "graphic_feature_param_manager.h"
#include "info_collection/rs_frame_stats_collection.h"
#include "rs_render_pipeline.h"

namespace OHOS {
namespace Rosen {

namespace {
constexpr size_t CLIENT_DUMP_TREE_TIMEOUT = 2000; // 2000ms
constexpr size_t MAX_NUMERIC_LENGTH = 20; // max digits for uint64_t decimal representation
#ifdef RS_ENABLE_GPU
static const int INT_INIT_VAL = 0;
static const int CREAT_NUM_ONE = 1;
static const int INIT_EGL_VERSION = 3;
static EGLDisplay g_tmpDisplay = EGL_NO_DISPLAY;
static EGLContext g_tmpContext = EGL_NO_CONTEXT;
#endif

static constexpr const char* LIFECYCLE_STATE_NAMES[] = {
    "CREATE",      // CREATE
    "RESUME",      // RESUME
    "FOREGROUND",  // FOREGROUND
    "BACKGROUND",  // BACKGROUND
    "STOP",        // STOP
    "DESTROYED",   // DESTROYED
    "STATE_COUNT"  // STATE_COUNT
};

static std::string LifecycleStateToString(RSUIDirectorLifecycleState state)
{
    uint8_t index = static_cast<uint8_t>(state);
    if (index < sizeof(LIFECYCLE_STATE_NAMES) / sizeof(LIFECYCLE_STATE_NAMES[0])) {
        return LIFECYCLE_STATE_NAMES[index];
    }
    return "UNKNOWN";
}
}

RSPipelineDumper::RSPipelineDumper(std::shared_ptr<AppExecFwk::EventHandler> mainHandler)
    : mainHandler_(mainHandler) {}

static bool IsNumber(const std::string& type)
{
    if (type.empty() || type.length() > MAX_NUMERIC_LENGTH) {
        return false;
    }
    auto number = static_cast<uint32_t>(std::count_if(type.begin(), type.end(), [](unsigned char c) {
        return std::isdigit(c);
    }));
    return number == type.length();
}

static bool SafeStrToU64(const std::string& str, uint64_t& outVal)
{
    if (str.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    uint64_t val = strtoull(str.c_str(), &end, 10);
    if (errno == ERANGE || end == str.c_str() || *end != '\0') {
        return false;
    }
    outVal = val;
    return true;
}

constexpr uint64_t MAX_PID_VALUE = 2147483647;

static std::string U16ToString(const std::u16string& str)
{
    return std::string(str.begin(), str.end());
}

static bool ExtractDumpInfo(std::unordered_set<std::u16string>& argSets, std::string& dumpInfo, std::u16string title)
{
    if (!RSUniRenderJudgement::IsUniRender()) {
        dumpInfo.append("\n---------------\n Not in UniRender and no information");
        return false;
    }
    if (argSets.size() < 2) {
        dumpInfo.append("\n---------------\n no need extract info");
        return false;
    }
    argSets.erase(title);
    if (!argSets.empty()) {
        dumpInfo = U16ToString(*argSets.begin());
    }
    return true;
}

#ifdef RS_ENABLE_GPU
static void InitGLES()
{
    g_tmpDisplay = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (g_tmpDisplay == EGL_NO_DISPLAY) {
        RS_LOGE("Failed to get default display.");
        return;
    }
    EGLint major;
    EGLint minor;
    if (eglInitialize(g_tmpDisplay, &major, &minor) == EGL_FALSE) {
        RS_LOGE("Failed to initialize EGL.");
        return;
    }

    EGLint numConfigs = INT_INIT_VAL;
    EGLConfig config;
    if (eglChooseConfig(g_tmpDisplay, nullptr, &config, CREAT_NUM_ONE, &numConfigs) == EGL_FALSE || numConfigs < 1) {
        RS_LOGE("Failed to choose EGL config.");
        eglTerminate(g_tmpDisplay);
        return;
    }
    const EGLint contextAttribs[] = { EGL_CONTEXT_CLIENT_VERSION, INIT_EGL_VERSION, EGL_NONE };
    g_tmpContext = eglCreateContext(g_tmpDisplay, config, EGL_NO_CONTEXT, contextAttribs);
    if (g_tmpContext == EGL_NO_CONTEXT) {
        RS_LOGE("Failed to create EGL context.");
        eglTerminate(g_tmpDisplay);
        return;
    }
    if (eglMakeCurrent(g_tmpDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE, g_tmpContext) == EGL_FALSE) {
        RS_LOGE("Failed to make EGL context current.");
        eglDestroyContext(g_tmpDisplay, g_tmpContext);
        eglTerminate(g_tmpDisplay);
        return;
    }
}

static void DestroyGLES()
{
    eglDestroyContext(g_tmpDisplay, g_tmpContext);
    g_tmpContext = EGL_NO_CONTEXT;
    eglTerminate(g_tmpDisplay);
    g_tmpDisplay = EGL_NO_DISPLAY;
}
#endif

uint32_t RSPipelineDumper::GenerateTaskId()
{
    static std::atomic<uint32_t> id;
    return id.fetch_add(1, std::memory_order::memory_order_relaxed);
}

void RSPipelineDumper::RenderPipelineDumpInit(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    // for renderPipeline dump init
    RegisterRSTreeFuncs(rpDumpManager);
    RegisterGpuFuncs(rpDumpManager);
    RegisterRSGfxFuncs(rpDumpManager);
    RegisterMemFuncs(rpDumpManager);
    RegisterBufferFuncs(rpDumpManager);
    RegisterSurfaceInfoFuncs(rpDumpManager);
    RegisterFpsFuncs(rpDumpManager);
    RegisterContextStatesFuncs(rpDumpManager);
    RegisterFrameStatsFuncs(rpDumpManager);
    RegisterScbPoolFuncs(rpDumpManager);
    RegisterAllRenderNodesFuncs(rpDumpManager);
    RegisterNodeMemSnapshotFuncs(rpDumpManager);
}

void RSPipelineDumper::RegisterFpsFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    auto renderType = RSUniRenderJudgement::GetUniRenderEnabledType();
    if (renderType == UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL) {
        return;
    }
    // fps info cmd, [windowname]/composer fps
    RSDumpFunc fpsInfoFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                    std::string &dumpString) -> void {
        FPSDumpProcess(argSets, dumpString, cmd);
    };

    // fps clear cmd : [surface name]/composer fpsClear
    RSDumpFunc fpsClearFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                     std::string &dumpString) -> void {
        FPSDumpClearProcess(argSets, dumpString, cmd);
    };

    // [windowname] hitchs
    RSDumpFunc hitchsFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                   std::string &dumpString) -> void {
        WindowHitchsDump(argSets, dumpString, cmd);
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::FPS_INFO, fpsInfoFunc },   { RSDumpID::FPS_CLEAR, fpsClearFunc },
        { RSDumpID::HITCHS, hitchsFunc },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterContextStatesFuncs(std::shared_ptr<RSPipelineDumpManager> rsDumpManager)
{
    RSDumpFunc pidInstanceFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        argSets.erase(cmd);
        if (argSets.size() < 2) {
            dumpString.append("Usage: contextStates <pid> <uiContextToken>\n");
            return;
        }
        std::vector<uint64_t> numericArgs;
        for (const auto &arg : argSets) {
            std::string argStr = U16ToString(arg);
            uint64_t val = 0;
            if (!IsNumber(argStr) || !SafeStrToU64(argStr, val)) {
                dumpString.append("Invalid arguments: pid and uiContextToken must be numbers\n");
                return;
            }
            numericArgs.emplace_back(val);
        }
        std::sort(numericArgs.begin(), numericArgs.end());
        pid_t pid = static_cast<pid_t>(numericArgs[0]);
        uint64_t token = numericArgs[1];
        ScheduleTask([this, pid, token, &dumpString]() {
            DumpUIContextStateInfo(pid, token, dumpString);
        });
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::UICONTEXT_STATES_INFO, pidInstanceFunc },
    };

    rsDumpManager->Register(handers);
}

void RSPipelineDumper::DumpUIContextStateInfo(pid_t pid, uint64_t token, std::string& dumpString) const
{
    auto& context = RSMainThread::Instance()->GetContext();
    dumpString.append("\n-- UIContextStates --\n");
    dumpString.append("Set pid: " + std::to_string(pid) + ", Token: " + std::to_string(token) + "\n");
    if (auto rsUIRenderDirector = context.GetUIRenderDirector(pid, token)) {
        dumpString.append("rsUIRenderDirector state is:" +
                          LifecycleStateToString(rsUIRenderDirector->GetCurrentState()) + "\n");
    }
    dumpString.append("-- Node Remain in Context\n");
    DumpNodeInfo(pid, token, dumpString);
}

void RSPipelineDumper::RegisterRSGfxFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    // Event Param List
    RSDumpFunc rsEventParamFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                         std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpRSEvenParam(dumpString); });
    };

    // rs log flag
    RSDumpFunc rsLogFlagFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                      std::string &dumpString) -> void {
        argSets.erase(cmd);
        if (!argSets.empty()) {
            std::string logFlag = U16ToString(*argSets.begin());
            if (RSLogManager::GetInstance().SetRSLogFlag(logFlag)) {
                dumpString.append("Successed to set flag: " + logFlag + "\n");
            } else {
                dumpString.append("Failed to set flag: " + logFlag + "\n");
            }
        }
    };

    // flush Jank Stats
    RSDumpFunc flushJankStatsRsFunc = [this](const std::u16string &cmd,
                                             std::unordered_set<std::u16string> &argSets,
                                             std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpJankStatsRs(dumpString); });
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::EVENT_PARAM_LIST, rsEventParamFunc },
        { RSDumpID::RS_LOG_FLAG, rsLogFlagFunc },
        { RSDumpID::RS_FLUSH_JANK_STATS, flushJankStatsRsFunc },
    };
    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterRSTreeFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    // RS surface node not on Tree
    RSDumpFunc rsSurfaceNodeNotOnTreeFunc = [this](const std::u16string& cmd,
                                                std::unordered_set<std::u16string>& argSets,
                                                std::string& dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpSurfaceNodesNotOnTree(dumpString); });
    };

    // RS render node not on Tree
    RSDumpFunc rsRenderNodeNotOnTreeFunc = [this](const std::u16string& cmd,
                                                std::unordered_set<std::u16string>& argSets,
                                                std::string& dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpRenderNodesNotOnTree(dumpString); });
    };

    // RS Tree
    RSDumpFunc rsTreeFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                   std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpRenderServiceTree(dumpString); });
    };

    // RS SurfaceNode
    RSDumpFunc surfaceNodeFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        argSets.erase(cmd);
        if (!argSets.empty()) {
            std::string idStr = U16ToString(*argSets.begin());
            uint64_t idVal = 0;
            if (!IsNumber(idStr) || !SafeStrToU64(idStr, idVal)) {
                dumpString.append("Invalid node ID format\n");
                return;
            }
            NodeId id = static_cast<NodeId>(idVal);
            ScheduleTask([this, &dumpString, &id]() { return DumpSurfaceNode(dumpString, id); });
        }
    };

    // Multi RS Trees
    RSDumpFunc multiRSTreesFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                         std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpRenderServiceTree(dumpString, false); });
    };

    // client tree
    RSDumpFunc rsClientFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                     std::string &dumpString) -> void {
        auto taskId = GenerateTaskId();
        ScheduleTask([this, taskId]() { RSMainThread::Instance()->SendClientDumpNodeTreeCommands(taskId); });
        RSMainThread::Instance()->CollectClientNodeTreeResult(taskId, dumpString, CLIENT_DUMP_TREE_TIMEOUT);
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::RS_NOT_ON_TREE_INFO, rsSurfaceNodeNotOnTreeFunc },
        { RSDumpID::RS_RENDER_NODE_NOT_ON_TREE_INFO, rsRenderNodeNotOnTreeFunc },
        { RSDumpID::RENDER_NODE_INFO, rsTreeFunc, RS_MAIN_THREAD_TAG },
        { RSDumpID::SURFACENODE_INFO, surfaceNodeFunc },
        { RSDumpID::MULTI_RSTREES_INFO, multiRSTreesFunc },
        { RSDumpID::CLIENT_INFO, rsClientFunc, RS_CLIENT_TAG },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterMemFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    // surface mem
    RSDumpFunc surfaceMemFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                       std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpAllNodesMemSize(dumpString); });
    };

    // Mem
    RSDumpFunc memDumpFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                    std::string &dumpString) -> void {
        DumpMem(argSets, dumpString);
    };

    // Mem lite
    RSDumpFunc memDumpLiteFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                    std::string &dumpString) -> void {
        DumpMem(argSets, dumpString, true);
    };

    // pid mem
    RSDumpFunc existPidMemFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        argSets.erase(cmd);
        DumpExistPidMem(argSets, dumpString);
    };

    // gpu mem
    RSDumpFunc gpuMemDumpFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        DumpGpuMem(argSets, dumpString);
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::SURFACE_MEM_INFO, surfaceMemFunc },
        { RSDumpID::MEM_INFO, memDumpFunc },
        { RSDumpID::MEM_INFO_LITE, memDumpLiteFunc },
        { RSDumpID::EXIST_PID_MEM_INFO, existPidMemFunc },
        { RSDumpID::GPU_MEM_INFO, gpuMemDumpFunc },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterGpuFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
#ifdef RS_ENABLE_VK
    // vk texture Limit
    RSDumpFunc vktextureLimitFunc = [this](const std::u16string &cmd,
                                           std::unordered_set<std::u16string> &argSets,
                                           std::string &dumpString) -> void {
        ScheduleTask([this, &dumpString]() { DumpVkTextureLimit(dumpString); });
    };
#endif
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
    // release gpu mem (debug only)
    RSDumpFunc releaseGpuMemFunc = [this](const std::u16string &cmd,
                                          std::unordered_set<std::u16string> &argSets,
                                          std::string &dumpString) -> void {
        DumpReleaseGpuMem(argSets, dumpString);
    };
#endif

    std::vector<RSDumpHander> handers = {
#ifdef RS_ENABLE_VK
        { RSDumpID::VK_TEXTURE_LIMIT, vktextureLimitFunc },
#endif
#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
        { RSDumpID::RELEASE_GPU_MEM, releaseGpuMemFunc },
#endif
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterBufferFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    RSDumpFunc currentFrameBufferFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                               std::string &dumpString) -> void {
        auto renderType = RSUniRenderJudgement::GetUniRenderEnabledType();
        if (renderType == UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL) {
            RS_TRACE_NAME("RSProcessDumper dump current frame buffer in UniRenderThread");
            RS_LOGD("dump current frame buffer in UniRenderThread");
            RSUniRenderThread::Instance().DumpCurrentFrameLayers();
        } else {
            ScheduleTask([this]() {
                std::vector<std::shared_ptr<HdiOutput>> hdiOutputVec;
                RSUniRenderThread::Instance().GetComposerClientManager()->GetAllScreenHdiOutput(hdiOutputVec);
                for (auto iter = hdiOutputVec.begin(); iter != hdiOutputVec.end(); iter++) {
                    (*iter)->DumpCurrentFrameLayers();
                }
            });
        }
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::CURRENT_FRAME_BUFFER, currentFrameBufferFunc },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::RegisterSurfaceInfoFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    // surface info
    RSDumpFunc surfaceInfoFunc = [this](const std::u16string &cmd, std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        auto renderType = RSUniRenderJudgement::GetUniRenderEnabledType();
        if (renderType == UniRenderEnabledType::UNI_RENDER_ENABLED_FOR_ALL) {
            RSUniRenderThread::Instance().DumpSurfaceInfo(dumpString);
        } else {
            ScheduleTask([this, &dumpString]() {
                std::vector<std::shared_ptr<HdiOutput>> hdiOutputVec;
                RSUniRenderThread::Instance().GetComposerClientManager()->GetAllScreenHdiOutput(hdiOutputVec);
                for (auto iter = hdiOutputVec.begin(); iter != hdiOutputVec.end(); iter++) {
                    (*iter)->Dump(dumpString, true);
                }
            });
        }
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::SURFACE_INFO, surfaceInfoFunc, RS_HW_THREAD_TAG },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::DumpSurfaceNodesNotOnTree(std::string& dumpString) const
{
    dumpString.append("\n");
    dumpString.append("-- Surface Node Not On Tree\n");

    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    nodeMap.TraversalNodes([&dumpString](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr) {
            return;
        }

        if (node->IsInstanceOf<RSSurfaceRenderNode>() && !node->IsOnTheTree()) {
            const auto& surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(node);
            dumpString += "\n node Id[" + std::to_string(node->GetId()) + "]:\n";
            const auto& surfaceConsumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
            if (surfaceConsumer == nullptr) {
                return;
            }
            surfaceConsumer->Dump(dumpString);
        }
    });
}

void RSPipelineDumper::DumpRenderNodesNotOnTree(std::string& dumpString) const
{
    dumpString.append("\n-- Render Node Not On Tree\n");
    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    nodeMap.TraversalNodes([&dumpString](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr) {
            return;
        }
        if (!node->IsOnTheTree() && node->GetParent().lock() == nullptr) {
            node->DumpTree(0, dumpString);
        }
    });
}

void RSPipelineDumper::DumpRenderServiceTree(std::string& dumpString, bool forceDumpSingleFrame) const
{
    dumpString.append("\n");
    dumpString.append("-- RenderServiceTreeDump: \n");
#ifdef RS_ENABLE_GPU
    RSMainThread::Instance()->RenderServiceTreeDump(dumpString, forceDumpSingleFrame, true);
#endif
}

void RSPipelineDumper::DumpAllNodesMemSize(std::string& dumpString) const
{
    dumpString.append("\n");
    dumpString.append("-- All Surfaces Memory Size\n");
    dumpString.append("the memory size of all surfaces buffer is : dumpend");

    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    nodeMap.TraversalNodes([&dumpString](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr || !node->IsInstanceOf<RSSurfaceRenderNode>()) {
            return;
        }

        const auto& surfaceNode = RSBaseRenderNode::ReinterpretCast<RSSurfaceRenderNode>(node);
        const auto& surfaceConsumer = surfaceNode->GetRSSurfaceHandler()->GetConsumer();
        if (surfaceConsumer == nullptr) {
            return;
        }

        surfaceConsumer->Dump(dumpString);
    });
}

void RSPipelineDumper::DumpRSEvenParam(std::string& dumpString) const
{
    dumpString.append("\n");
    dumpString.append("-- EventParamListDump: \n");
    RSMainThread::Instance()->RsEventParamDump(dumpString);
}

void RSPipelineDumper::DumpJankStatsRs(std::string& dumpString) const
{
    dumpString.append("\n");
    RSJankStats::GetInstance().ReportJankStats();
    dumpString.append("flush done\n");
}

#ifdef RS_ENABLE_VK
void RSPipelineDumper::DumpVkTextureLimit(std::string& dumpString) const
{
    dumpString.append("\n");
    dumpString.append("-- vktextureLimit:\n");
    auto vkInterface = RsVulkanContext::Get(RenderEngineType::BASIC_RENDER).GetRsVulkanInterface();
    VkPhysicalDevice physicalDevice = vkInterface->GetPhysicalDevice();
    if (physicalDevice == VK_NULL_HANDLE) {
        dumpString.append("Vulkan physical device not available\n");
        return;
    }
    VkPhysicalDeviceProperties deviceProperties;
    vkGetPhysicalDeviceProperties(physicalDevice, &deviceProperties);

    uint32_t maxTextureWidth = deviceProperties.limits.maxImageDimension2D;
    uint32_t maxTextureHeight = deviceProperties.limits.maxImageDimension2D;
    dumpString.append(
        "width: " + std::to_string(maxTextureWidth) + " height: " + std::to_string(maxTextureHeight) + "\n");
}
#endif

void RSPipelineDumper::DumpExistPidMem(std::unordered_set<std::u16string>& argSets, std::string& dumpString) const
{
    if (!RSUniRenderJudgement::IsUniRender()) {
        dumpString.append("\n---------------\n Not in UniRender and no information");
        return;
    }

    std::string type;
    if (!argSets.empty()) {
        type = U16ToString(*argSets.begin());
    }
    int pid = 0;
    if (!type.empty() && IsNumber(type)) {
        pid = std::atoi(type.c_str());
        MemoryManager::DumpExitPidMem(dumpString, pid);
    } else {
        dumpString.append("\n---------------\n Pid is error \n" + type);
    }
}

void RSPipelineDumper::DumpSurfaceNode(std::string& dumpString, NodeId id) const
{
    dumpString.append("\n");
    dumpString.append("-- SurfaceNode\n");

    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    auto node = nodeMap.GetRenderNode<RSSurfaceRenderNode>(id);
    if (node == nullptr) {
        dumpString +=  std::to_string(id) + " is invalid ID\n";
        return;
    }
    dumpString += "ID: " + std::to_string(node->GetId()) + "\n";
    dumpString += "Name: " + node->GetName() + "\n";
    dumpString += "SrcRect: [" + std::to_string(node->GetSrcRect().left_) + "," +
        std::to_string(node->GetSrcRect().top_) + "," +
        std::to_string(node->GetSrcRect().width_) + "," +
        std::to_string(node->GetSrcRect().height_) + "]\n";
    dumpString += "DstRect: [" + std::to_string(node->GetDstRect().left_) + "," +
        std::to_string(node->GetDstRect().top_) + "," +
        std::to_string(node->GetDstRect().width_) + "," +
        std::to_string(node->GetDstRect().height_) + "]\n";
    dumpString += "CornerRadius: [" + std::to_string(node->GetRenderProperties().GetCornerRadius().x_) + "," +
        std::to_string(node->GetRenderProperties().GetCornerRadius().y_) + "," +
        std::to_string(node->GetRenderProperties().GetCornerRadius().z_) + "," +
        std::to_string(node->GetRenderProperties().GetCornerRadius().w_) + "]\n";
    dumpString += "Bounds: [" + std::to_string(node->GetRenderProperties().GetBoundsWidth()) + "," +
        std::to_string(node->GetRenderProperties().GetBoundsHeight()) + "]\n";
    if (auto& contextClipRegion = node->contextClipRect_) {
        dumpString += "ContextClipRegion: [" + std::to_string(contextClipRegion->GetWidth()) + "," +
                      std::to_string(contextClipRegion->GetHeight()) + "]\n";
    } else {
        dumpString += "ContextClipRegion: [ empty ]\n";
    }
    dumpString += "Zorder: " + std::to_string(node->GetRenderProperties().GetPositionZ()) + "\n";
    dumpString += "IsOnTheTree: " + std::to_string(node->IsOnTheTree()) + "\n";
    dumpString += "Visible: " + std::to_string(node->GetRenderProperties().GetVisible()) + "\n";
    dumpString += "OcclusionBg: " + std::to_string(node->GetAbilityBgAlpha())+ "\n";
    dumpString += "Alpha: " + std::to_string(node->GetRenderProperties().GetAlpha()) +
                  "(include ContextAlpha: " + std::to_string(node->contextAlpha_) + ")\n";
    dumpString += "GlobalAlpha: " + std::to_string(node->GetGlobalAlpha()) + "\n";
    dumpString += node->GetVisibleRegion().GetRegionInfo() + "\n";
    const auto consumer = node->GetRSSurfaceHandler()->GetConsumer();
    if (consumer == nullptr) {
        return;
    }
    dumpString += "Consumer Info: \n";
    consumer->Dump(dumpString);
}

void RSPipelineDumper::DumpMem(std::unordered_set<std::u16string>& argSets, std::string& dumpString, bool isLite) const
{
    if (!RSUniRenderJudgement::IsUniRender()) {
        dumpString.append("\n---------------\nNot in UniRender and no information");
        return;
    }
    std::string type;
    if (argSets.size() > 1) {
        argSets.erase(u"dumpMem");
        type = U16ToString(*argSets.begin());
    }
    int pid = 0;
    if (!type.empty() && IsNumber(type)) {
        pid = std::atoi(type.c_str());
    }
    ScheduleTask([this, &argSets, &dumpString, &type, &pid, isLite]() {
        return MemoryManager::DumpMem(argSets, dumpString, type, pid, isLite);
    });
}

void RSPipelineDumper::DumpGpuMem(std::unordered_set<std::u16string>& argSets, std::string& dumpString) const
{
    if (!RSUniRenderJudgement::IsUniRender()) {
        dumpString.append("\n---------------\nNot in UniRender and no information");
        return;
    }
    std::string type;
    if (argSets.size() > 1) {
        argSets.erase(u"dumpGpuMem");
        type = U16ToString(*argSets.begin());
    }
    ScheduleTask([this, &argSets, &dumpString, &type]() {
        return MemoryManager::DumpGpuMem(argSets, dumpString, type);
    });
}

#if defined(ROSEN_OHOS) && defined(RS_ENABLE_VK)
bool RSPipelineDumper::ParseGpuMemoryType(const std::string& arg, GpuMemoryType& type) const
{
    uint64_t value = 0;
    if (!IsNumber(arg) || !SafeStrToU64(arg, value)) {
        return false;
    }
    if (value >= static_cast<uint64_t>(GpuMemoryType::MAX)) {
        return false;
    }
    type = static_cast<GpuMemoryType>(value);
    return true;
}

void RSPipelineDumper::DumpReleaseGpuMem(std::unordered_set<std::u16string>& argSets, std::string& dumpString) const
{
    argSets.erase(u"releaseGpuMem");
    if (argSets.size() < 2) {
        dumpString.append("releaseGpuMem requires <surfaceNodeId> and <GpuType>, but got " +
                          std::to_string(argSets.size()) + " arg(s)\n");
        return;
    }

    NodeId surfaceNodeId = INVALID_NODEID;
    GpuMemoryType type = GpuMemoryType::MAX;
    bool hasNodeId = false;
    bool hasType = false;
    for (const auto& arg : argSets) {
        std::string argStr = U16ToString(arg);
        GpuMemoryType parsedType = GpuMemoryType::MAX;
        if (!hasType && ParseGpuMemoryType(argStr, parsedType)) {
            type = parsedType;
            hasType = true;
            continue;
        }
        uint64_t value = 0;
        if (!hasNodeId && IsNumber(argStr) && SafeStrToU64(argStr, value)) {
            surfaceNodeId = static_cast<NodeId>(value);
            hasNodeId = true;
        }
    }
    if (!hasNodeId) {
        dumpString.append("releaseGpuMem invalid or missing surfaceNodeId\n");
        return;
    }
    if (!hasType) {
        dumpString.append("releaseGpuMem invalid or missing GpuType, GpuType: 0\n");
        return;
    }

    if (renderPipeline_ == nullptr) {
        dumpString.append("releaseGpuMem render pipeline is nullptr\n");
        return;
    }
    renderPipeline_->ReleaseGpuMemory(surfaceNodeId, type);
    dumpString.append("releaseGpuMem posted, surfaceNodeId: " +
                      std::to_string(surfaceNodeId) + "\n");
}
#endif

void RSPipelineDumper::WindowHitchsDump(
    std::unordered_set<std::u16string>& argSets, std::string& dumpString, const std::u16string& arg) const
{
    auto iter = argSets.find(arg);
    if (iter != argSets.end()) {
        std::string layerArg;
        argSets.erase(iter);
        if (!argSets.empty()) {
            layerArg = U16ToString(*argSets.begin());
        }
        ScheduleTask([this, &dumpString, &layerArg]() {
            std::vector<std::shared_ptr<HdiOutput>> hdiOutputVec;
            RSUniRenderThread::Instance().GetComposerClientManager()->GetAllScreenHdiOutput(hdiOutputVec);
            for (auto iter = hdiOutputVec.begin(); iter != hdiOutputVec.end(); iter++) {
                (*iter)->DumpHitchs(dumpString, layerArg);
            }
        });
    }
}

void RSPipelineDumper::FPSDumpClearProcess(std::unordered_set<std::u16string>& argSets,
    std::string& dumpString, const std::u16string& arg) const
{
    auto iter = argSets.find(arg);
    if (iter == argSets.end()) {
        return ;
    }
    argSets.erase(iter);
    if (argSets.empty()) {
        RS_LOGE("FPSDumpClearProcess layer name is not specified");
        return ;
    }
    RS_TRACE_NAME("RSServiceDumper::FPSDumpClearProcess");
    std::string option("");
    std::string argStr("");
    RSSurfaceFpsManager::GetInstance().ProcessParam(argSets, option, argStr);
    ClearFps(dumpString, argStr);
}

void RSPipelineDumper::ClearFps(std::string& dumpString, std::string& layerName) const
{
    ScheduleTask([this, &dumpString, &layerName]() {
        std::vector<std::shared_ptr<HdiOutput>> hdiOutputVec;
        RSUniRenderThread::Instance().GetComposerClientManager()->GetAllScreenHdiOutput(hdiOutputVec);
        for (auto iter = hdiOutputVec.begin(); iter != hdiOutputVec.end(); iter++) {
            (*iter)->ClearFpsDump(dumpString, layerName);
        }
    });
}

void RSPipelineDumper::FPSDumpProcess(std::unordered_set<std::u16string>& argSets,
    std::string& dumpString, const std::u16string& arg) const
{
    auto iter = argSets.find(arg);
    if (iter == argSets.end()) {
        return ;
    }
    argSets.erase(iter);
    if (argSets.empty()) {
        RS_LOGE("FPSDumpProcess layer name is not specified");
        return ;
    }
    RS_TRACE_NAME("RSServiceDumper::FPSDumpProcess");
    std::string option("");
    std::string argStr("");
    RSSurfaceFpsManager::GetInstance().ProcessParam(argSets, option, argStr);
    DumpFps(dumpString, argStr);
}

void RSPipelineDumper::DumpFps(std::string& dumpString, std::string& layerName) const
{
    ScheduleTask([this, &dumpString, &layerName]() {
        std::vector<std::shared_ptr<HdiOutput>> hdiOutputVec;
        RSUniRenderThread::Instance().GetComposerClientManager()->GetAllScreenHdiOutput(hdiOutputVec);
        for (auto iter = hdiOutputVec.begin(); iter != hdiOutputVec.end(); iter++) {
            (*iter)->DumpFps(dumpString, layerName);
        }
    });
}

void RSPipelineDumper::RegisterFrameStatsFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    RSDumpFunc frameStatsInfoFunc = [this](const std::u16string &cmd,
                                            std::unordered_set<std::u16string> &argSets,
                                            std::string &dumpString) -> void {
        RS_TRACE_NAME("RSPipelineDumper::DumpFrameStats");
        dumpString.append(RSFrameStatsCollection::GetInstance().DumpFrameStats());
    };

    RSDumpFunc frameStatsClearFunc = [this](const std::u16string &cmd,
                                             std::unordered_set<std::u16string> &argSets,
                                             std::string &dumpString) -> void {
        RS_TRACE_NAME("RSPipelineDumper::ResetFrameStats");
        RSFrameStatsCollection::GetInstance().ResetFrameStats();
        dumpString.append("Framestats counters cleared.\n");
    };

    std::vector<RSDumpHander> handers = {
        { RSDumpID::FRAME_STATS_INFO, frameStatsInfoFunc },
        { RSDumpID::FRAME_STATS_CLEAR, frameStatsClearFunc },
    };

    rpDumpManager->Register(handers);
}

void RSPipelineDumper::ScheduleTask(std::function<void()> task) const
{
    if (mainHandler_) {
        mainHandler_->PostSyncTask(task, AppExecFwk::EventQueue::Priority::IMMEDIATE);
        return;
    }
    RS_LOGE("RSPipelineDumper::ScheduleTask mainHandler_ is null");
}

void RSPipelineDumper::RegisterScbPoolFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    RSDumpFunc scbPoolInfoFunc = [this](const std::u16string &cmd,
                                        std::unordered_set<std::u16string> &argSets,
                                        std::string &dumpString) -> void {
        RS_TRACE_NAME("RSPipelineDumper::DumpScbPool");
        RS_LOGI("[SCB_COV] RegisterScbPoolFuncs: handler invoked (scbpool cmd)");
        ScheduleTask([&dumpString]() { RSScbNodeMemoryPool::Instance().Dump(dumpString); });
    };
 
    std::vector<RSDumpHander> handers = {
        { RSDumpID::SCB_POOL_INFO, scbPoolInfoFunc, "SCB Memory Pool" },
    };
 
    rpDumpManager->Register(handers);
}
 
void RSPipelineDumper::RegisterAllRenderNodesFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    RSDumpFunc allRenderNodesInfoFunc = [this](const std::u16string &cmd,
                                         std::unordered_set<std::u16string> &argSets,
                                         std::string &dumpString) -> void {
        RS_TRACE_NAME("RSPipelineDumper::DumpAllRenderNodes");
        RS_LOGI("[SCB_COV] RegisterAllRenderNodesFuncs: handler invoked (allrendernodes/scbnodes cmd)");
        ScheduleTask([this, &dumpString]() { DumpAllRenderNodes(dumpString); });
    };
 
    std::vector<RSDumpHander> handers = {
        { RSDumpID::ALL_RENDER_NODES_INFO, allRenderNodesInfoFunc, "All Render Nodes List" },
    };
 
    rpDumpManager->Register(handers);
}
 
void RSPipelineDumper::DumpAllRenderNodes(std::string& dumpString) const
{
    char buf[512];
    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    pid_t scbPid = RSRenderNodeGC::Instance().GetScbPid();
 
    dumpString.append("\n=== All Render Nodes List (pid:");
    dumpString.append(std::to_string(getpid()));
    dumpString.append(") ===\n");
 
    uint32_t totalCount = 0;
    uint32_t scbCount = 0;
    uint32_t nonScbCount = 0;
    uint32_t inPoolCount = 0;
    uint32_t notInPoolCount = 0;
    uint32_t onTreeCount = 0;
    uint32_t notOnTreeCount = 0;
 
    dumpString.append("nodeId,pid,isScb,type,onTree,inPool,chunk,slot,globalSlot,surfaceName\n");
 
    auto getSurfaceName = [&nodeMap](const std::shared_ptr<RSRenderNode>& node) -> std::string {
        auto cur = node;
        while (cur != nullptr) {
            if (cur->GetType() == RSRenderNodeType::SURFACE_NODE) {
                auto surfaceNode = cur->ReinterpretCastTo<RSSurfaceRenderNode>();
                RS_LOGI_LIMIT("[SCB_COV] getSurfaceName: parent-chain hit SURFACE_NODE, name=%{public}s",
                    surfaceNode ? surfaceNode->GetName().c_str() : "null");
                return surfaceNode ? surfaceNode->GetName() : "";
            }
            auto parent = cur->GetParent().lock();
            cur = parent;
        }
        NodeId rootId = node->GetInstanceRootNodeId();
        if (rootId != INVALID_NODEID) {
            auto rootNode = nodeMap.GetRenderNode<RSRenderNode>(rootId);
            if (rootNode != nullptr && rootNode->GetType() == RSRenderNodeType::SURFACE_NODE) {
                auto surfaceNode = rootNode->ReinterpretCastTo<RSSurfaceRenderNode>();
                RS_LOGI_LIMIT("[SCB_COV] getSurfaceName: root-node fallback hit, rootId=%{public}" PRIu64,
                    rootId);
                return surfaceNode ? surfaceNode->GetName() : "";
            }
            RS_LOGI_LIMIT("[SCB_COV] getSurfaceName: root-node found but not SURFACE_NODE, rootId=%{public}" PRIu64,
                rootId);
        } else {
            RS_LOGI_LIMIT("[SCB_COV] getSurfaceName: INVALID_NODEID, no fallback");
        }
        return "";
    };
 
    // Build PID → surfaceName map from on-tree nodes for fallback lookup.
    std::unordered_map<pid_t, std::string> pidSurfaceMap;
    nodeMap.TraversalNodes([&](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr || !node->IsOnTheTree()) {
            return;
        }
        pid_t pid = ExtractPid(node->GetId());
        if (pidSurfaceMap.count(pid) > 0) {
            return;
        }
        auto name = getSurfaceName(std::static_pointer_cast<RSRenderNode>(node));
        if (!name.empty()) {
            pidSurfaceMap[pid] = name;
        }
    });
    RS_LOGI("[SCB_COV] DumpAllRenderNodes: pidSurfaceMap built, size=%{public}zu", pidSurfaceMap.size());
 
    nodeMap.TraversalNodes([&](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr) {
            return;
        }
        ++totalCount;
 
        NodeId nodeId = node->GetId();
        pid_t pid = ExtractPid(nodeId);
        bool isScb = (pid == scbPid);
        if (isScb) {
            ++scbCount;
            RS_LOGI_LIMIT("[SCB_COV] DumpAllRenderNodes: isScb branch, nodeId=%{public}" PRIu64, nodeId);
        } else {
            ++nonScbCount;
        }
        if (node->IsOnTheTree()) {
            ++onTreeCount;
        } else {
            ++notOnTreeCount;
            RS_LOGI_LIMIT("[SCB_COV] DumpAllRenderNodes: notOnTree branch, nodeId=%{public}" PRIu64, nodeId);
        }
 
        std::string typeStr;
        RSRenderNode::DumpNodeType(node->GetType(), typeStr);
 
        const void* rawPtr = static_cast<const void*>(node.get());
        RSScbNodeMemoryPool::SlotInfo slotInfo = RSScbNodeMemoryPool::Instance().GetSlotInfo(rawPtr);
        if (slotInfo.found) {
            ++inPoolCount;
            RS_LOGI_LIMIT("[SCB_COV] DumpAllRenderNodes: inPool branch, nodeId=%{public}" PRIu64
                ", chunk=%{public}u, slot=%{public}u", nodeId, slotInfo.chunkIndex, slotInfo.slotInChunk);
        } else {
            ++notInPoolCount;
        }
 
        std::string surfaceName = getSurfaceName(std::static_pointer_cast<RSRenderNode>(node));
        if (surfaceName.empty()) {
            auto it = pidSurfaceMap.find(pid);
            if (it != pidSurfaceMap.end()) {
                surfaceName = it->second;
                RS_LOGI_LIMIT("[SCB_COV] DumpAllRenderNodes: surfaceName via pidSurfaceMap fallback, pid=%{public}d",
                    pid);
            } else {
                RS_LOGI_LIMIT("[SCB_COV] DumpAllRenderNodes: surfaceName empty (no fallback), pid=%{public}d", pid);
            }
        }
        int len = snprintf_s(buf, sizeof(buf), sizeof(buf) - 1,
            "%llu,%d,%d,%s,%d,%d,%u,%u,%u,",
            static_cast<unsigned long long>(nodeId), pid, isScb ? 1 : 0,
            typeStr.c_str(),
            node->IsOnTheTree() ? 1 : 0,
            slotInfo.found ? 1 : 0,
            slotInfo.found ? slotInfo.chunkIndex : 0,
            slotInfo.found ? slotInfo.slotInChunk : 0,
            slotInfo.found ? slotInfo.globalSlot : 0);
        if (len > 0) {
            dumpString.append(buf, len);
        } else {
            RS_LOGE("RSPipelineDumper::DumpAllRenderNodes snprintf_s failed, nodeId:%{public}" PRIu64, nodeId);
        }
        dumpString.append(surfaceName);
        dumpString.append("\n");
    });
 
    dumpString.append("\nSummary: total=");
    dumpString.append(std::to_string(totalCount));
    dumpString.append(", scbNodes=");
    dumpString.append(std::to_string(scbCount));
    dumpString.append(", nonScbNodes=");
    dumpString.append(std::to_string(nonScbCount));
    dumpString.append(", inPool=");
    dumpString.append(std::to_string(inPoolCount));
    dumpString.append(", notInPool=");
    dumpString.append(std::to_string(notInPoolCount));
    dumpString.append(", onTree=");
    dumpString.append(std::to_string(onTreeCount));
    dumpString.append(", notOnTree=");
    dumpString.append(std::to_string(notOnTreeCount));
    dumpString.append("\n");
 
    dumpString.append("SCB Pool: totalSlots=");
    dumpString.append(std::to_string(RSScbNodeMemoryPool::Instance().GetTotalSlots()));
    dumpString.append(", freeSlots=");
    dumpString.append(std::to_string(RSScbNodeMemoryPool::Instance().GetFreeSlotCount()));
    dumpString.append(", chunks=");
    dumpString.append(std::to_string(RSScbNodeMemoryPool::Instance().GetChunkCount()));
    dumpString.append(", scbPid=");
    dumpString.append(std::to_string(scbPid));
    dumpString.append("\n");
 
    RS_LOGI("[SCB_COV] DumpAllRenderNodes done: total=%{public}u, scb=%{public}u, nonScb=%{public}u, "
        "inPool=%{public}u, notInPool=%{public}u, onTree=%{public}u, notOnTree=%{public}u, scbPid=%{public}d",
        totalCount, scbCount, nonScbCount, inPoolCount, notInPoolCount, onTreeCount, notOnTreeCount, scbPid);
}
 
void RSPipelineDumper::DumpNodeInfo(pid_t pid, uint64_t token, std::string& dumpString) const
{
    dumpString.append("\n-- Node Count Statistics --\n");

    std::unordered_map<RSRenderNodeType, uint32_t> nodeTypeCount = {
        {RSRenderNodeType::UNKNOW, 0},
        {RSRenderNodeType::RS_NODE, 0},
        {RSRenderNodeType::SCREEN_NODE, 0},
        {RSRenderNodeType::SURFACE_NODE, 0},
        {RSRenderNodeType::PROXY_NODE, 0},
        {RSRenderNodeType::CANVAS_NODE, 0},
        {RSRenderNodeType::EFFECT_NODE, 0},
        {RSRenderNodeType::LOGICAL_DISPLAY_NODE, 0},
        {RSRenderNodeType::DEPTH_NODE, 0},
        {RSRenderNodeType::WINDOW_KEYFRAME_NODE, 0},
        {RSRenderNodeType::ROOT_NODE, 0},
        {RSRenderNodeType::CANVAS_DRAWING_NODE, 0},
        {RSRenderNodeType::UNION_NODE, 0},
    };

    uint32_t gpuCanvasDrawingNodeCount = 0;
    uint32_t nonGpuCanvasDrawingNodeCount = 0;

    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    nodeMap.TraversalNodes([&nodeTypeCount, token, &gpuCanvasDrawingNodeCount, &nonGpuCanvasDrawingNodeCount, pid](
                               const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node == nullptr) {
            return;
        }

        if (node->GetUIContextToken() == token && ExtractPid(node->GetId()) == pid) {
            RSRenderNodeType nodeType = node->GetType();
            if (nodeTypeCount.find(nodeType) != nodeTypeCount.end()) {
                nodeTypeCount[nodeType]++;
            }
#ifdef RS_MODIFIERS_DRAW_ENABLE
            if (nodeType == RSRenderNodeType::CANVAS_DRAWING_NODE) {
                const auto& canvasDrawingNode = RSBaseRenderNode::ReinterpretCast<RSCanvasDrawingRenderNode>(node);
                if (canvasDrawingNode->bufferDraw_) {
                    gpuCanvasDrawingNodeCount++;
                } else {
                    nonGpuCanvasDrawingNodeCount++;
                }
            }
#endif
        }
    });
    
    dumpString.append("RootNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::ROOT_NODE]) + "\n");
    dumpString.append("SurfaceNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::SURFACE_NODE]) + "\n");
    dumpString.append("CanvasNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::CANVAS_NODE]) + "\n");
#ifdef RS_MODIFIERS_DRAW_ENABLE
    dumpString.append("CanvasDrawingNode: " +
                      std::to_string(nodeTypeCount[RSRenderNodeType::CANVAS_DRAWING_NODE]) + " (GPU: " +
                      std::to_string(gpuCanvasDrawingNodeCount) + ", Non-GPU: " +
                      std::to_string(nonGpuCanvasDrawingNodeCount) + ")\n");
#else
    dumpString.append("CanvasDrawingNode: " +
                      std::to_string(nodeTypeCount[RSRenderNodeType::CANVAS_DRAWING_NODE]) + "\n");
#endif
    dumpString.append("DepthNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::DEPTH_NODE]) + "\n");
    dumpString.append("EffectNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::EFFECT_NODE]) + "\n");
    dumpString.append("ProxyNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::PROXY_NODE]) + "\n");
    dumpString.append("WindowKeyFrameNode: " +
                      std::to_string(nodeTypeCount[RSRenderNodeType::WINDOW_KEYFRAME_NODE]) + "\n");
    dumpString.append("UnionNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::UNION_NODE]) + "\n");
    dumpString.append("ScreenNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::SCREEN_NODE]) + "\n");
    dumpString.append("LogicalDisplayNode: " +
                      std::to_string(nodeTypeCount[RSRenderNodeType::LOGICAL_DISPLAY_NODE]) + "\n");
    dumpString.append("RsNode: " + std::to_string(nodeTypeCount[RSRenderNodeType::RS_NODE]) + "\n");
    dumpString.append("Unknow: " + std::to_string(nodeTypeCount[RSRenderNodeType::UNKNOW]) + "\n");
    
    dumpString.append("-- End Node Count Statistics --\n");
}

namespace {
constexpr size_t NODE_MEM_LABEL_WIDTH = 20;
constexpr size_t BYTES_PER_KB = 1024;
constexpr size_t PERCENT_BASE = 100;
constexpr size_t AVG_LABEL_PADDING = 9;
 
struct NodeMemDimensionStats {
    size_t structSize = 0;
    size_t modifiersSize = 0;
    size_t propertiesSize = 0;
    size_t drawableSize = 0;
    size_t animationSize = 0;
    size_t containerOverhead = 0;
    size_t miscPtrSize = 0;
    size_t selfTotal = 0;
 
    void Add(const RSNodeMemoryInfo& info)
    {
        structSize += info.structSize;
        modifiersSize += info.modifiersSize;
        propertiesSize += info.propertiesSize;
        drawableSize += info.drawableSize;
        animationSize += info.animationSize;
        containerOverhead += info.containerOverhead;
        miscPtrSize += info.miscPtrSize;
        selfTotal += info.GetSelfTotal();
    }
};

struct NodeMemSnapshotStats {
    uint32_t rootCount = 0;
    uint32_t totalNodeCount = 0;
    uint32_t inTreeCount = 0;
    uint32_t orphanCount = 0;
    size_t grandTotal = 0;
    std::map<std::string, uint32_t> typeCountMap;
    std::map<std::string, size_t> typeMemMap;
    NodeMemDimensionStats globalStats;
    std::map<std::string, NodeMemDimensionStats> typeDimMap;
    std::unordered_set<NodeId> countedNodeIds;
 
    void AddNode(const RSNodeMemoryInfo& info)
    {
        // Defensive: an empty info (nodeId 0) must not be counted.
        if (info.nodeId == 0) {
            return;
        }
        // Skip nodes already counted via another path (cycle / multi-parent).
        if (!countedNodeIds.insert(info.nodeId).second) {
            return;
        }
        totalNodeCount++;
        if (info.inTree) {
            inTreeCount++;
        } else {
            orphanCount++;
        }
        typeCountMap[info.nodeType]++;
        typeMemMap[info.nodeType] += info.GetSelfTotal();
        typeDimMap[info.nodeType].Add(info);
        globalStats.Add(info);
    }
 
    void AddSubtree(const RSNodeMemoryInfo& info)
    {
        AddNode(info);
        for (const auto& child : info.children) {
            AddSubtree(child);
        }
    }
};

void AppendDimensionLine(std::string& out, const std::string& label, const char* holders,
    size_t val, size_t base)
{
    out += "  " + label + std::string(NODE_MEM_LABEL_WIDTH - label.size(), ' ');
    out += std::to_string(val) + " bytes (" + std::to_string(val / BYTES_PER_KB) + " KB)";
    if (base > 0) {
        out += "  " + std::to_string(val * PERCENT_BASE / base) + "%";
    }
    if (holders != nullptr && holders[0] != '\0') {
        out += "  <- " + std::string(holders);
    }
    out += "\n";
}

void AppendDimensionBreakdown(std::string& out, const NodeMemDimensionStats& stats)
{
    AppendDimensionLine(out, "StructSize", "node object itself", stats.structSize, stats.selfTotal);
    AppendDimensionLine(out, "ModifiersSize", "modifiersNG_", stats.modifiersSize, stats.selfTotal);
    AppendDimensionLine(out, "PropertiesSize", "renderProperties_", stats.propertiesSize, stats.selfTotal);
    AppendDimensionLine(out, "DrawableSize", "drawableVec_ + renderDrawable_",
        stats.drawableSize, stats.selfTotal);
    AppendDimensionLine(out, "AnimationSize", "animationManager_", stats.animationSize, stats.selfTotal);
    AppendDimensionLine(out, "ContainerOverhead",
        "children_ modifiersNG_ properties_ dirtySlots_ visibleFilterChild_ visibleEffectChild_ "
        "disappearingChildren_ allHwcNodeAndFilterNode_ subtreeParallelNodes_ uiContextTokenList_ "
        "stagingDrawCmdList_", stats.containerOverhead, stats.selfTotal);
    AppendDimensionLine(out, "MiscPtrSize",
        "sharedTransitionParam_ displaySync_ filterRegionInfo_ opincRootCache_ layerPartRenderCache_ "
        "stagingRenderParams_ nodeName_ rsLayersPerScreen_ stagingUECChildren_ fullChildrenList_",
        stats.miscPtrSize, stats.selfTotal);
}

void AppendPerTypeStatistics(std::string& out, const NodeMemSnapshotStats& stats)
{
    out += "--- Per-type statistics ---\n";
    for (const auto& [type, count] : stats.typeCountMap) {
        auto memIt = stats.typeMemMap.find(type);
        size_t mem = (memIt != stats.typeMemMap.end()) ? memIt->second : 0;
        size_t avg = (count > 0) ? (mem / count) : 0;
        out += type + ": " + std::to_string(count) +
               " nodes, " + std::to_string(mem) + " bytes (" +
               std::to_string(mem / BYTES_PER_KB) + " KB)" +
               ", avg " + std::to_string(avg) + " bytes (" +
               std::to_string(avg / BYTES_PER_KB) + " KB)\n";
    }
}

void AppendPerTypeDimensionBreakdown(std::string& out, const NodeMemSnapshotStats& stats)
{
    out += "--- Per-type dimension breakdown ---\n";
    for (const auto& [type, ts] : stats.typeDimMap) {
        auto countIt = stats.typeCountMap.find(type);
        uint32_t count = (countIt != stats.typeCountMap.end()) ? countIt->second : 0;
        out += "[" + type + "] " + std::to_string(count) + " nodes, " +
               std::to_string(ts.selfTotal) + " bytes (" +
               std::to_string(ts.selfTotal / BYTES_PER_KB) + " KB)\n";
        AppendDimensionBreakdown(out, ts);
        if (count > 0) {
            out += "  AvgPerNode" + std::string(AVG_LABEL_PADDING, ' ') +
                   std::to_string(ts.selfTotal / count) + " bytes (" +
                   std::to_string(ts.selfTotal / count / BYTES_PER_KB) + " KB)\n";
        }
    }
}

void AppendSummary(std::string& out, const NodeMemSnapshotStats& stats, uint64_t nodeMapSize)
{
    out += "\n=== Summary ===\n";
    uint32_t skippedCount = 0;
    if (nodeMapSize >= stats.countedNodeIds.size()) {
        skippedCount = static_cast<uint32_t>(nodeMapSize - stats.countedNodeIds.size());
    }
    if (skippedCount > 0) {
        out += "WARNING: " + std::to_string(skippedCount) +
               " node(s) in NodeMap were not counted (likely in a cycle, " +
               "self-referenced, or orphaned under a non-root parent). " +
               "See the [Unreachable Nodes] section below for details.\n";
    }
    out += "Total nodes: " + std::to_string(stats.totalNodeCount) +
           "  (root nodes: " + std::to_string(stats.rootCount) +
           ", inTree: " + std::to_string(stats.inTreeCount) +
           ", orphan: " + std::to_string(stats.orphanCount) +
           ", NodeMap total: " + std::to_string(nodeMapSize) + ")\n";
    size_t globalSelfTotal = stats.globalStats.selfTotal;
    out += "Total subtree memory: " + std::to_string(stats.grandTotal) + " bytes (" +
           std::to_string(stats.grandTotal / BYTES_PER_KB) + " KB)\n";
    out += "Total self memory:    " + std::to_string(globalSelfTotal) + " bytes (" +
           std::to_string(globalSelfTotal / BYTES_PER_KB) + " KB)\n";
    if (stats.totalNodeCount > 0) {
        out += "Average per node: " + std::to_string(globalSelfTotal / stats.totalNodeCount) +
               " bytes (" + std::to_string(globalSelfTotal / stats.totalNodeCount / BYTES_PER_KB) + " KB)\n";
    }
    out += "--- Global dimension breakdown ---\n";
    AppendDimensionBreakdown(out, stats.globalStats);
    AppendPerTypeStatistics(out, stats);
    AppendPerTypeDimensionBreakdown(out, stats);
}

// Bounds the parent-chain walk when diagnosing why a node is unreachable. Matches the
// collector's MAX_DEPTH so a truncated chain is reported instead of walked forever.
constexpr size_t MAX_PARENT_WALK = 256;
 
std::string GetUnreachableReason(const std::shared_ptr<RSRenderNode>& node,
    const RSRenderNodeMap& nodeMap, NodeId& parentId)
{
    const NodeId nodeId = node->GetId();
    parentId = 0;
    bool selfReferenced = false;
    for (const auto& childWeak : node->GetChildrenList()) {
        auto child = childWeak.lock();
        if (child && child->GetId() == nodeId) {
            selfReferenced = true;
            break;
        }
    }
    auto parent = node->GetParent().lock();
    if (parent) {
        parentId = parent->GetId();
        selfReferenced = selfReferenced || (parentId == nodeId);
    }
    if (selfReferenced) {
        return "SelfReferenced";
    }
    std::unordered_set<NodeId> visited { nodeId };
    auto current = parent;
    for (size_t step = 0; step < MAX_PARENT_WALK && current; ++step) {
        if (!visited.insert(current->GetId()).second) {
            return "Cycle";
        }
        current = current->GetParent().lock();
    }
    if (current) {
        return "DepthTruncated";
    }
    if (parent && !nodeMap.GetRenderNode<RSBaseRenderNode>(parentId)) {
        return "DanglingParent";
    }
    return "Unknown";
}

void AppendUnreachableNodes(std::string& out, const RSRenderNodeMap& nodeMap,
    const NodeMemSnapshotStats& stats, RSNodeMemorySnapshotCollector& collector)
{
    std::vector<NodeId> uncountedIds;
    nodeMap.TraversalNodes([&uncountedIds, &stats](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (node && stats.countedNodeIds.count(node->GetId()) == 0) {
            uncountedIds.push_back(node->GetId());
        }
    });
    if (uncountedIds.empty()) {
        return;
    }
    out += "\n=== Unreachable Nodes (" + std::to_string(uncountedIds.size()) +
        ", not counted in totals) ===\n";
    size_t unreachableSelf = 0;
    for (NodeId id : uncountedIds) {
        auto node = nodeMap.GetRenderNode<RSRenderNode>(id);
        if (!node) {
            continue;
        }
        NodeId parentId = 0;
        const std::string reason = GetUnreachableReason(node, nodeMap, parentId);
        // SELF_ONLY avoids recursing through a cycle; the subtree members are reported
        // individually as their own uncounted entries. Collect first: the collector fills
        // nodeType via the protected RSRenderNode::DumpNodeType, which this free helper
        // cannot call directly.
        auto info = collector.Collect(node, RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY);
        out += "  NodeId=" + std::to_string(id) + "  type=" + info.nodeType +
            "  parent=" + std::to_string(parentId) +
            "  childCount=" + std::to_string(node->GetChildrenList().size()) +
            "  reason=" + reason + "\n";
        unreachableSelf += info.GetSelfTotal();
        out += collector.FormatAsText(info);
    }
    out += "Unreachable self memory: " + std::to_string(unreachableSelf) + " bytes (" +
        std::to_string(unreachableSelf / BYTES_PER_KB) + " KB), not included in totals\n";
}

void CollectChildNodeIds(const RSRenderNodeMap& nodeMap, std::unordered_set<NodeId>& childNodeIds)
{
    nodeMap.TraversalNodes([&childNodeIds](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (!node) {
            return;
        }
        for (const auto& childWeak : node->GetChildrenList()) {
            auto child = childWeak.lock();
            if (child) {
                childNodeIds.insert(child->GetId());
            }
        }
    });
}

RSNodeMemorySnapshotCollector::DumpDimension ParseNodeMemSnapshotArgs(
    const std::unordered_set<std::u16string>& argSets, NodeId& nodeId, std::string& invalidArg)
{
    auto dimension = RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE;
    for (const auto& arg : argSets) {
        std::string argStr = U16ToString(arg);
        if (argStr == "--self") {
            dimension = RSNodeMemorySnapshotCollector::DumpDimension::SELF_ONLY;
        } else if (argStr == "--subtree") {
            dimension = RSNodeMemorySnapshotCollector::DumpDimension::SUBTREE;
        } else if (argStr == "--pointers") {
            dimension = RSNodeMemorySnapshotCollector::DumpDimension::WITH_POINTERS;
        } else if (IsNumber(argStr)) {
            if (!SafeStrToU64(argStr, nodeId)) {
                invalidArg = argStr;
                return dimension;
            }
        }
    }
    return dimension;
}
} // namespace

void RSPipelineDumper::RegisterNodeMemSnapshotFuncs(std::shared_ptr<RSPipelineDumpManager> rpDumpManager)
{
    RSDumpFunc nodeMemSnapshotFunc = [this](const std::u16string &cmd,
                                            std::unordered_set<std::u16string> &argSets,
                                            std::string &dumpString) -> void {
        RS_TRACE_NAME("RSPipelineDumper::DumpNodeMemSnapshot");
        argSets.erase(cmd);
        ScheduleTask([this, &argSets, &dumpString]() { DumpNodeMemSnapshot(argSets, dumpString); });
    };
 
    std::vector<RSDumpHander> handers = {
        { RSDumpID::NODE_MEM_SNAPSHOT_INFO, nodeMemSnapshotFunc, "Node Memory Snapshot" },
    };
 
    rpDumpManager->Register(handers);
}

void RSPipelineDumper::DumpNodeMemSnapshot(
    std::unordered_set<std::u16string>& argSets, std::string& dumpString) const
{
    // Parse arguments: [nodeId] [--self|--subtree|--pointers]
    NodeId nodeId = 0;
    std::string invalidArg;
    auto dimension = ParseNodeMemSnapshotArgs(argSets, nodeId, invalidArg);
    if (!invalidArg.empty()) {
        dumpString = "Invalid node ID format: " + invalidArg;
        return;
    }
    if (nodeId != 0) {
        DumpSingleNodeMemSnapshot(nodeId, dimension, dumpString);
        return;
    }
    DumpAllNodesMemSnapshot(dimension, dumpString);
}

void RSPipelineDumper::DumpSingleNodeMemSnapshot(NodeId nodeId,
    RSNodeMemorySnapshotCollector::DumpDimension dimension, std::string& dumpString) const
{
    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    auto targetNode = nodeMap.GetRenderNode<RSRenderNode>(nodeId);
    if (!targetNode) {
        dumpString = "Node not found: " + std::to_string(nodeId);
        return;
    }
    RSNodeMemorySnapshotCollector collector;
    dumpString = collector.FormatAsText(collector.Collect(targetNode, dimension));
}

void RSPipelineDumper::DumpAllNodesMemSnapshot(
    RSNodeMemorySnapshotCollector::DumpDimension dimension, std::string& dumpString) const
{
    const auto& nodeMap = RSMainThread::Instance()->GetContext().GetNodeMap();
    RSNodeMemorySnapshotCollector collector;
 
    // Nodes that are children of another node are printed as part of their
    // parent's subtree, so only root nodes are used as traversal entry points.
    std::unordered_set<NodeId> childNodeIds;
    CollectChildNodeIds(nodeMap, childNodeIds);
 
    dumpString = "=== RS Node Memory Snapshot (All Nodes, Tree Traversal) ===\n";
    NodeMemSnapshotStats stats;
    nodeMap.TraversalNodes([&](const std::shared_ptr<RSBaseRenderNode>& node) {
        if (!node || childNodeIds.count(node->GetId()) > 0) {
            return;
        }
        auto info = collector.Collect(node, dimension);
        dumpString += "\n" + collector.FormatAsText(info);
        stats.grandTotal += info.subtreeTotalSize;
        stats.rootCount++;
        stats.AddSubtree(info);
    });
 
    AppendSummary(dumpString, stats, nodeMap.GetSize());
    AppendUnreachableNodes(dumpString, nodeMap, stats, collector);
}
} // Rosen
} // OHOS