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

#include <cstdio>
#include <iostream>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_canvas_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context.h"
#include "ui/rs_ui_director.h"

using namespace OHOS;
using namespace OHOS::Rosen;

namespace {
constexpr int SLEEP_FOR_FLUSH_MS = 500;
constexpr unsigned int HOLD_WINDOW_S = 30;
constexpr size_t DUMP_BUFFER_SIZE = 512;

void PrintHeader(const std::string& title)
{
    std::cout << "\n====== " << title << " ======" << std::endl;
}

// Runs a shell command and returns its whole stdout.
std::string RunCommand(const char* command)
{
    std::string output;
    FILE* pipe = popen(command, "r");
    if (pipe == nullptr) {
        return output;
    }
    char buffer[DUMP_BUFFER_SIZE];
    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
        output += buffer;
    }
    pclose(pipe);
    return output;
}

// Extracts the value inside "field[value]" from a dump string.
std::string ExtractDumpField(const std::string& dump, const std::string& field)
{
    auto pos = dump.find(field);
    if (pos == std::string::npos) {
        return "NOT_FOUND";
    }
    auto start = pos + field.size();
    auto end = dump.find(']', start);
    return dump.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

// Extracts a plain "field: value," field from a server dump line.
std::string ExtractServerField(const std::string& line, const std::string& field)
{
    auto pos = line.find(field);
    if (pos == std::string::npos) {
        return "NOT_FOUND";
    }
    auto start = pos + field.size();
    auto end = line.find(',', start);
    return line.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

// Finds the dump line that describes the given node id, e.g. "SURFACE_NODE[123], ...".
std::string FindServerNodeLine(const std::string& dump, NodeId id)
{
    const std::string key = "[" + std::to_string(id) + "]";
    auto pos = dump.find(key);
    if (pos == std::string::npos) {
        return "";
    }
    auto lineStart = dump.rfind('\n', pos);
    lineStart = (lineStart == std::string::npos) ? 0 : lineStart + 1;
    auto lineEnd = dump.find('\n', pos);
    return dump.substr(lineStart, lineEnd == std::string::npos ? std::string::npos : lineEnd - lineStart);
}

// Dumps server-side nodes that are not attached to the render tree, which is
// where this demo's nodes live (the demo never attaches them to a display).
std::string DumpServerNodes()
{
    return RunCommand("hidumper -s 10 -a allNodeNotOnTree 2>/dev/null");
}

// 本 demo 不是 UI 进程，没有 vsync 驱动隐式刷新。节点命令进入的是各 RSUIContext
// 自己的事务处理器（RSTransactionHandler），必须逐实例 flush；全局
// RSTransaction::FlushImplicitTransaction() 只刷全局代理，刷不到实例事务。
void FlushContextTransactions(const std::vector<std::shared_ptr<RSUIContext>>& contexts)
{
    bool flushed = false;
    for (const auto& context : contexts) {
        if (context == nullptr) {
            continue;
        }
        auto transaction = context->GetRSTransaction();
        if (transaction != nullptr) {
            transaction->FlushImplicitTransaction();
            flushed = true;
        }
    }
    if (!flushed) {
        RSTransaction::FlushImplicitTransaction();
    }
}

void PrintClientNode(const std::string& tag, const std::shared_ptr<RSNode>& node,
    const std::shared_ptr<RSUIContext>& context)
{
    std::string dump;
    node->Dump(dump);
    std::cout << "[客户端][" << tag << "] nodeId:" << node->GetId()
        << " token:" << (context ? std::to_string(context->GetToken()) : "空")
        << " contextIsSceneBoard:" << (context && context->IsSceneBoard() ? "true" : "false") << std::endl;
    std::cout << "[客户端][" << tag << "] Dump: " << dump << std::endl;
}

// Prints the server-side view of one node and compares it with the client view.
// expectToken == 0 means "skip the token check"; otherwise the token must appear
// in the server-side token list (the list keeps every instance that ever owned
// the node, while GetUIContextToken() is only the current owner).
void PrintServerNode(const std::string& tag, NodeId id, const std::string& serverDump,
    const std::string& expectServerScb, uint64_t expectToken)
{
    std::string line = FindServerNodeLine(serverDump, id);
    if (line.empty()) {
        std::cout << "[服务端][" << tag << "] nodeId:" << id
            << " 未找到（节点尚未下发到服务端）" << std::endl;
        return;
    }
    std::string token = ExtractServerField(line, "RSUIContextToken: ");
    std::string scb = ExtractServerField(line, "isSceneBoard: ");
    bool tokenMatch = (expectToken == 0) || (token.find(std::to_string(expectToken)) != std::string::npos);
    std::cout << "[服务端][" << tag << "] nodeId:" << id
        << " RSUIContextToken:" << token
        << " isSceneBoard:" << scb
        << "（期望 " << expectServerScb << "）-> "
        << (scb == expectServerScb ? "一致" : "不一致");
    if (expectToken != 0) {
        std::cout << "; token 含 " << expectToken << " -> " << (tokenMatch ? "一致" : "不一致");
    }
    std::cout << std::endl;
}

struct ServerNodeExpect {
    std::string tag;
    NodeId id;
    uint64_t expectToken;
};

void DumpAndCompareNodes(const std::string& title, const std::string& serverDump,
    const std::vector<ServerNodeExpect>& expects, const std::string& expectScb)
{
    PrintHeader(title);
    for (const auto& expect : expects) {
        PrintServerNode(expect.tag, expect.id, serverDump, expectScb, expect.expectToken);
    }
}

// Convenience wrapper for the four nodes created in step 2.
void DumpAndCompareStep(const std::string& title, const std::string& serverDump,
    const std::shared_ptr<RSNode>& canvasA, const std::shared_ptr<RSNode>& canvasB,
    const std::shared_ptr<RSNode>& surfaceA, const std::shared_ptr<RSNode>& surfaceB,
    const std::string& expectScb, const std::vector<uint64_t>& expectTokens)
{
    DumpAndCompareNodes(title, serverDump,
        { { "canvasA", canvasA->GetId(), expectTokens[0] },
          { "canvasB", canvasB->GetId(), expectTokens[1] },
          { "surfaceA", surfaceA->GetId(), expectTokens[2] },
          { "surfaceB", surfaceB->GetId(), expectTokens[3] } }, expectScb);
}
} // namespace

int main()
{
    std::cout << "====== SceneBoard 一致性演示 ======" << std::endl;
    std::cout << "客户端 pid:" << getpid() << std::endl;

    // ------------------------------------------------------------------
    // Step 1: create two contexts — contextA marked as SceneBoard, contextB unmarked.
    // ------------------------------------------------------------------
    PrintHeader("步骤 1：创建 director/context（A=SceneBoard，B=普通实例）");
    auto screenId = RSInterfaces::GetInstance().GetDefaultScreenId();
    sptr<IRemoteObject> connectToRender = RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    if (connectToRender == nullptr) {
        std::cout << "连接渲染服务失败，退出" << std::endl;
        return 0;
    }
    auto directorA = RSUIDirector::Create(connectToRender);
    if (directorA == nullptr || directorA->GetRSUIContext() == nullptr) {
        std::cout << "创建 directorA 失败，退出" << std::endl;
        return 0;
    }
    auto contextA = directorA->GetRSUIContext();
    directorA->MarkAsSceneBoard(); // 为 SCB 实例做单向身份声明
    std::cout << "[客户端] contextA token:" << contextA->GetToken()
        << " isSceneBoard:" << (contextA->IsSceneBoard() ? "true" : "false") << std::endl;

    auto directorB = RSUIDirector::Create(connectToRender);
    if (directorB == nullptr || directorB->GetRSUIContext() == nullptr) {
        std::cout << "创建 directorB 失败，退出" << std::endl;
        return 0;
    }
    auto contextB = directorB->GetRSUIContext();
    std::cout << "[客户端] contextB token:" << contextB->GetToken()
        << " isSceneBoard:" << (contextB->IsSceneBoard() ? "true" : "false") << std::endl;

    // ------------------------------------------------------------------
    // Step 2: create nodes under both instances and attach canvases to their
    // surfaces, so the nodes are actually sent to the render service.
    // ------------------------------------------------------------------
    PrintHeader("步骤 2：在 A（已标记）与 B（未标记）下创建节点并挂到各自 surface");
    // isRenderServiceNode=true：canvas 节点直接创建在 render_service 主线程，
    // 这样服务端 dump 才能看到它的 UIContextToken 与 isSceneBoard。
    auto canvasA = RSCanvasNode::Create(true, false, contextA);
    auto canvasB = RSCanvasNode::Create(true, false, contextB);
    PrintClientNode("canvasA@A", canvasA, contextA);
    PrintClientNode("canvasB@B", canvasB, contextB);

    RSSurfaceNodeConfig surfaceConfigA = { .SurfaceNodeName = "demo_scb_surface_A" };
    auto surfaceA = RSSurfaceNode::Create(surfaceConfigA, false, contextA);
    RSSurfaceNodeConfig surfaceConfigB = { .SurfaceNodeName = "demo_scb_surface_B" };
    auto surfaceB = RSSurfaceNode::Create(surfaceConfigB, false, contextB);
    PrintClientNode("surfaceA@A", surfaceA, contextA);
    PrintClientNode("surfaceB@B", surfaceB, contextB);

    // 挂到 surface 下，节点才会真正下发到 render_service。
    surfaceA->AddChild(canvasA, -1);
    surfaceB->AddChild(canvasB, -1);
    // 必须手动 flush，否则 canvas 的 create/addChild 命令只留在客户端事务缓冲里。
    FlushContextTransactions({ contextA, contextB });

    usleep(SLEEP_FOR_FLUSH_MS * 1000); // 等待服务端处理事务
    // 同一进程内只要有一个实例被标记，服务端按 pid 回退判定，所有节点均为 1。
    DumpAndCompareStep("步骤 2：服务端节点对照（出生标识）", DumpServerNodes(),
        canvasA, canvasB, surfaceA, surfaceB, "1",
        { contextA->GetToken(), contextB->GetToken(), contextA->GetToken(), contextB->GetToken() });

    // ------------------------------------------------------------------
    // Step 3: migrate canvasA from contextA to contextB.
    // Expectation: current-owner token switches to B, while the server-side
    // birth identity (isSceneBoard) must stay 1.
    // ------------------------------------------------------------------
    PrintHeader("步骤 3：将 canvasA 从 A 迁移到 B（属主改变，出生标识不变）");
    canvasA->SetRSUIContext(contextB);
    PrintClientNode("canvasA@B(迁移后)", canvasA, contextB);
    FlushContextTransactions({ contextA, contextB });
    usleep(SLEEP_FOR_FLUSH_MS * 1000);
    // 迁移后服务端 token 列表同时保留 A 与 B：列表记录所有曾属主，当前属主取最后一个。
    DumpAndCompareStep("步骤 3：服务端节点对照（迁移后出生标识仍为 1）", DumpServerNodes(),
        canvasA, canvasB, surfaceA, surfaceB, "1",
        { contextB->GetToken(), contextB->GetToken(), contextA->GetToken(), contextB->GetToken() });

    // ------------------------------------------------------------------
    // Step 4: client-side consistency check between node identity and its context.
    // ------------------------------------------------------------------
    PrintHeader("步骤 4：客户端一致性检查");
    auto check = [](const std::string& tag, const std::string& dumpToken,
        const std::shared_ptr<RSUIContext>& context, const std::string& expectScb) {
        bool tokenMatch = (context != nullptr) && (dumpToken == std::to_string(context->GetToken()));
        std::string scb = (context && context->IsSceneBoard()) ? "true" : "false";
        bool scbMatch = (scb == expectScb);
        std::cout << "[检查][" << tag << "] dump.UIContext=" << dumpToken
            << " context.token=" << (context ? std::to_string(context->GetToken()) : "空")
            << " -> token " << (tokenMatch ? "一致" : "不一致")
            << "; contextIsSceneBoard=" << scb << "（期望 " << expectScb << "）-> "
            << (scbMatch ? "一致" : "不一致") << std::endl;
    };
    // RSNode::Dump appends to the string, so each node needs a fresh buffer;
    // otherwise ExtractDumpField would always read the first node's UIContext.
    std::string dumpTmp;
    canvasA->Dump(dumpTmp);
    check("canvasA@B", ExtractDumpField(dumpTmp, "UIContext["), contextB, "false");
    dumpTmp.clear();
    canvasB->Dump(dumpTmp);
    check("canvasB@B", ExtractDumpField(dumpTmp, "UIContext["), contextB, "false");
    dumpTmp.clear();
    surfaceA->Dump(dumpTmp);
    check("surfaceA@A", ExtractDumpField(dumpTmp, "UIContext["), contextA, "true");
    dumpTmp.clear();
    surfaceB->Dump(dumpTmp);
    check("surfaceB@B", ExtractDumpField(dumpTmp, "UIContext["), contextB, "false");

    // ------------------------------------------------------------------
    // Step 5: cross-instance ownership at creation time. canvasC is born
    // under A (SCB) but explicitly owned by B; canvasD is born under B but
    // explicitly owned by A. The birth identity (isSceneBoard) follows the
    // creating instance, not the later explicit owner.
    // ------------------------------------------------------------------
    PrintHeader("步骤 5：创建时显式错位属主（出生标识跟随创建实例）");
    auto canvasC = RSCanvasNode::Create(true, false, contextA);
    auto canvasD = RSCanvasNode::Create(true, false, contextB);
    canvasC->SetRSUIContext(contextB); // 出生在 A(SCB)，属主显式切到 B(普通)
    canvasD->SetRSUIContext(contextA); // 出生在 B(普通)，属主显式切到 A(SCB)
    PrintClientNode("canvasC@B(出生A)", canvasC, contextB);
    PrintClientNode("canvasD@A(出生B)", canvasD, contextA);
    surfaceB->AddChild(canvasC, -1);
    surfaceA->AddChild(canvasD, -1);
    FlushContextTransactions({ contextA, contextB });
    usleep(SLEEP_FOR_FLUSH_MS * 1000);
    // 与已标记实例 A 同 pid，服务端按进程级回退判定两个节点出生标识均为 1；
    // token 列表 = 创建实例 token + 显式属主实例 token。
    DumpAndCompareNodes("步骤 5：服务端节点对照（错位属主，出生标识均 1）", DumpServerNodes(),
        { { "canvasC", canvasC->GetId(), contextB->GetToken() },
          { "canvasD", canvasD->GetId(), contextA->GetToken() } }, "1");

    // ------------------------------------------------------------------
    // Step 6: how to compare with the server side manually.
    // ------------------------------------------------------------------
    PrintHeader("步骤 6：与服务端 dump 的对照指引");
    std::cout << "本 demo 每一步已自动执行服务端 dump 并逐节点对照；也可手动抓取：" << std::endl
        << "  hdc shell \"hidumper -s 10 -a allNodeNotOnTree\"  （未挂树节点，含 isSceneBoard / RSUIContextToken）" << std::endl
        << "  hdc shell \"hidumper -s 10 -a RSTree\"            （挂树节点，含 isSceneBoard / RSUIContextToken）" << std::endl
        << "  hdc shell \"hidumper -s 10 -a allrendernodes\"    （全部节点 CSV，含 isScb/inPool/chunk/slot）" << std::endl
        << "  hdc shell \"hidumper -s 10 -a uiContextState <pid> <token>\"" << std::endl;
    std::cout << "字段对照：" << std::endl
        << "  服务端 'RSUIContextToken: [ <token> ]'  <->  客户端 'UIContext[<token>]'" << std::endl
        << "  服务端 'isSceneBoard: 1/0'              <->  节点出生标识（创建时确定，不随迁移改变）" << std::endl;
    std::cout << "预期：" << std::endl
        << "  canvasA 迁移后：服务端 isSceneBoard 保持 1（出生标识，不追溯），" << std::endl
        << "                  服务端 RSUIContextToken 列表追加 contextB 的 token（列表保留所有曾属主，" << std::endl
        << "                  当前属主 GetUIContextToken() 已切到 B），" << std::endl
        << "                  而客户端 contextIsSceneBoard 打印 false（当前 context 视角）。" << std::endl
        << "  未标记实例 B 的节点：服务端 isSceneBoard 仍为 1（与已标记实例 A 同 pid，进程级回退），" << std::endl
        << "                  而客户端 contextIsSceneBoard 打印 false —— 实例标志与节点标记按设计" << std::endl
        << "                  就是分离的（进程身份 vs 实例声明）。" << std::endl
        << "  错位属主节点（canvasC/canvasD）：出生标识跟随创建实例（进程级回退均为 1），" << std::endl
        << "                  token 列表同时含创建实例与显式属主实例的 token。" << std::endl;

    // ------------------------------------------------------------------
    // Step 7: keep the process (and thus the server-side nodes) alive, so the
    // server-side dump commands above can be run against this demo process.
    // ------------------------------------------------------------------
    PrintHeader("步骤 7：保留服务端抓取窗口");
    std::cout << "进程将保持存活 " << HOLD_WINDOW_S << " 秒，期间可在设备上执行：" << std::endl
        << "  hidumper -s 10 -a allNodeNotOnTree / RSTree / allrendernodes / uiContextState" << std::endl
        << "对照上方打印的节点 id 与 token。" << std::endl;
    sleep(HOLD_WINDOW_S);
    return 0;
}
