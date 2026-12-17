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

#include <iostream>

#include "dm/display_manager.h"
#include "securec.h"

#include "draw/canvas.h"
#include "image/bitmap.h"

#include "feature/composite_layer/rs_composite_layer_utils.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_canvas_node.h"
#include "ui/rs_ui_director.h"

using namespace OHOS;
using namespace OHOS::Rosen;

constexpr uint32_t SLEEP_TIME = 3;
constexpr int32_t WINDOW_WIDTH = 1200;
constexpr int32_t WINDOW_HEIGHT = 2600;
constexpr uint32_t TOTAL_RUN_TIME = 20;
constexpr uint32_t COLOR_SWITCH_INTERVAL = 6;
std::shared_ptr<RSUIDirector> rsUiDirector;
std::shared_ptr<RSSurfaceNode> appwindow;
std::shared_ptr<RSSurfaceNode> surfaceNode;
std::shared_ptr<RSCanvasNode> canvasNode1;
std::shared_ptr<RSCanvasNode> canvasNode2;
uint64_t screenId = 0;

namespace {
bool InitSurface()
{
    std::cout << "InitSurface" << std::endl;
    DisplayId displayId = DisplayManager::GetInstance().GetDefaultDisplayId();

    auto connectToRender =
        OHOS::Rosen::RSInterfaces::GetInstance().GetConnectToRenderToken(displayId);
    rsUiDirector = RSUIDirector::Create(connectToRender);
    rsUiDirector->SendMessages();

    RSSurfaceNodeConfig surfaceNodeConfig;
    surfaceNodeConfig.SurfaceNodeName = "composite_layer_app";
    RSSurfaceNodeType surfaceNodeType = RSSurfaceNodeType::APP_WINDOW_NODE;
    std::cout << "RSSurfaceNode::Create" << std::endl;
    appwindow = RSSurfaceNode::Create(surfaceNodeConfig, surfaceNodeType, true, false,
        rsUiDirector->GetRSUIContext());

    if (!appwindow) {
        return false;
    }
    appwindow->SetBounds(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
    appwindow->SetFrame(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
    appwindow->SetPositionZ(RSSurfaceNode::POINTER_WINDOW_POSITION_Z);
    screenId = DisplayManager::GetInstance().GetDisplayById(displayId)->GetId();
    std::cout << "ScreenId: " << screenId << std::endl;
    appwindow->AttachToDisplay(screenId);
    rsUiDirector->SetRSSurfaceNode(appwindow);

    RSSurfaceNodeConfig surfaceNodeConfig1;
    surfaceNodeConfig1.SurfaceNodeName = "composite_layer";
    surfaceNode = RSSurfaceNode::Create(surfaceNodeConfig1, false, rsUiDirector->GetRSUIContext());
    surfaceNode->SetBounds(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
    surfaceNode->SetFrame(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT);
    appwindow->AddChild(surfaceNode, -1);

    std::cout << "rsUiDirector->SendMessages" << std::endl;
    rsUiDirector->SendMessages();
    sleep(SLEEP_TIME);

    canvasNode1 = RSCanvasNode::Create(false, false, rsUiDirector->GetRSUIContext());
    canvasNode1->SetBounds(5, 5, 600, 1000);
    canvasNode1->SetFrame(5, 5, 600, 1000);
    canvasNode1->SetBackgroundColor(SK_ColorYELLOW);
    surfaceNode->AddChild(canvasNode1, -1);

    canvasNode2 = RSCanvasNode::Create(false, false, rsUiDirector->GetRSUIContext());
    canvasNode2->SetBounds(10, 10, 400, 800);
    canvasNode2->SetFrame(10, 10, 400, 800);
    canvasNode2->SetBackgroundColor(SK_ColorBLUE);
    canvasNode1->AddChild(canvasNode2, -1);
    canvasNode1->SetAlpha(0.5);
    canvasNode2->SetAlpha(0.5);

    std::cout << "SetCompositeLayer" << std::endl;
    surfaceNode->SetCompositeLayer(TopLayerZOrder::CHARGE_ACTION_TEXT);
    rsUiDirector->SendMessages();
    sleep(SLEEP_TIME);
    return true;
}

bool isRemote = true;

void PrintCallback()
{
    std::cout << "OnRemoteDied Callback" << std::endl;
    isRemote = false;
}
}

int main()
{
    OnRemoteDiedCallback callback = PrintCallback;
    RSInterfaces::GetInstance().SetOnRemoteDiedCallback(callback);

    std::cout << "rs composite layer self drawing demo start!" << std::endl;
    std::cout << "rs composite layer self drawing demo stage 1 Init" << std::endl;
    InitSurface();
    rsUiDirector->SendMessages();
    sleep(SLEEP_TIME);

    std::cout << "rs composite layer self drawing demo stage MoveTo" << std::endl;
    uint32_t elapsedTime = 0;
    while (isRemote && elapsedTime < TOTAL_RUN_TIME) {
        canvasNode1->SetBackgroundColor(SK_ColorWHITE);
        canvasNode2->SetBackgroundColor(SK_ColorRED);
        rsUiDirector->SendMessages();
        sleep(SLEEP_TIME);
        elapsedTime += COLOR_SWITCH_INTERVAL;
        canvasNode1->SetBackgroundColor(SK_ColorYELLOW);
        canvasNode2->SetBackgroundColor(SK_ColorBLUE);
        rsUiDirector->SendMessages();
        sleep(SLEEP_TIME);
        elapsedTime += COLOR_SWITCH_INTERVAL;
    }

    std::cout << "rs composite layer self drawing demo end!" << std::endl;
    return 0;
}