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

#include <iostream>
#include <surface.h>

#include "foundation/window/window_manager/interfaces/innerkits/wm/window.h"

#include "image_source.h"
#include "pixel_map.h"
#include "transaction/rs_interfaces.h"
#include "transaction/rs_transaction.h"
#include "ui/rs_root_node.h"
#include "ui/rs_display_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_surface_extractor.h"
#include "ui/rs_ui_director.h"

using namespace OHOS;
using namespace OHOS::Rosen;
using namespace std;

#define MY_LOGE(...) Println("[ERR]", "(", __FUNCTION__, ":", __LINE__, ")", ":", ##__VA_ARGS__)
template<class... Args>

void Println(Args&&... args)
{
    (cout << ... << std::forward<Args>(args)) << "\n";
}

[[maybe_unused]]
shared_ptr<Media::PixelMap> DecodePicture(const string& pathName,
    const Media::AllocatorType& allocatorType = Media::AllocatorType::SHARE_MEM_ALLOC)
{
    MY_LOGE("decode start: ------------ ", pathName);
    MY_LOGE("decode 1: CreateImageSource");
    uint32_t errCode = 0;
    unique_ptr<Media::ImageSource> imageSource =
        Media::ImageSource::CreateImageSource(pathName, Media::SourceOptions(), errCode);
    if (imageSource == nullptr || errCode != 0) {
        MY_LOGE("imageSource : ", (imageSource != nullptr), ", err:", errCode);
        return nullptr;
    }

    MY_LOGE("decode 2: CreatePixelMap");
    Media::DecodeOptions decodeOpt;
    decodeOpt.allocatorType = allocatorType;
    shared_ptr<Media::PixelMap> pixelmap = imageSource->CreatePixelMap(decodeOpt, errCode);
    if (pixelmap == nullptr || errCode != 0) {
        MY_LOGE("pixelmap == nullptr, err:", errCode);
        return nullptr;
    }
    MY_LOGE("w x h: ", pixelmap->GetWidth(), "x", pixelmap->GetHeight());
    MY_LOGE("AllocatorType: ", (int)pixelmap->GetAllocatorType());
    MY_LOGE("fd: ", (!pixelmap->GetFd() ? "null" : to_string(*(int*)pixelmap->GetFd())));
    MY_LOGE("decode success: ------------");
    return pixelmap;
}

constexpr float MAX_ZORDER = 1e5f;
constexpr size_t VIEWPORT_WIDTH = 500;
constexpr size_t VIEWPORT_HEIGHT = 200;
constexpr uint32_t BACKGROUND_COLOR = 0xFFFF0000;
// if you never set the pixelmap of the surface watermark,
// the color of the surface watermark will be filled with this color.
constexpr uint32_t SURFACE_WATERMARK_COLOR = 0x6F0000FF;
// constexpr const char* SURFACE_WATERMARK_NAME = "SurfaceWatermarkTest";

std::pair<vector<NodeId>, vector<RSSurfaceNode::SharedPtr>> CreateRSSurfaceNodeList(int32_t num, ScreenId screenId,
    std::shared_ptr<RSUIDirector> rsUiDirector,
    int width = VIEWPORT_WIDTH, int height = VIEWPORT_HEIGHT, int32_t interval = 0)
{
    std::pair<vector<NodeId>, vector<RSSurfaceNode::SharedPtr>> nodeList;
    for (int i = 0; i < num; i++) {
        RSSurfaceNodeConfig config {
            .SurfaceNodeName = "SurfaceWatermarkTest" + std::to_string(num),
            .isSync = true,
        };
        RSSurfaceNodeType type = RSSurfaceNodeType::SELF_DRAWING_WINDOW_NODE;
        auto rsUIContext = rsUiDirector->GetRSUIContext();
        auto surfaceNode = RSSurfaceNode::Create(config, type, true, false, rsUIContext);
        if (surfaceNode == nullptr) {
            MY_LOGE("surfaceNode is nullptr");
            return {};
        }
        surfaceNode->SetPositionZ(MAX_ZORDER - num);
        surfaceNode->SetBounds({0, 0, width + interval * num, height + interval * num});
        surfaceNode->SetBackgroundColor(BACKGROUND_COLOR);
        surfaceNode->SetFrameGravity(Gravity::RESIZE_ASPECT);
        rsUiDirector->SendMessages();

        surfaceNode->AttachToDisplay(screenId);
        rsUiDirector->SendMessages();
        nodeList.first.push_back(surfaceNode->GetId());
        nodeList.second.push_back(surfaceNode);
        std::cout << "surfaceNodeInit:" +  std::to_string(num) << std::endl;
    }
    return nodeList;
}

int main()
{
    auto& rsInterfaces = RSInterfaces::GetInstance();
    auto screenId = rsInterfaces.GetDefaultScreenId();

    if (screenId == INVALID_SCREEN_ID) {
        MY_LOGE("GetDefaultScreenId failed");
        screenId = 0;
    }
    auto connectToRender =
        OHOS::Rosen::RSInterfaces::GetInstance().GetConnectToRenderToken(screenId);
    auto rsUiDirector = RSUIDirector::Create(token);
    if (rsUiDirector == nullptr) {
        MY_LOGE("rsUiDirector is nullptr");
        return {};
    }
    // init watermark
    std::shared_ptr<Media::PixelMap> pixelmap;
    constexpr auto isUsePicture = true;
    constexpr const char* picturePath = "/data/test.png";
    if constexpr (isUsePicture) {
        pixelmap = DecodePicture(picturePath);
    } else {
        constexpr uint32_t color[1] = { SURFACE_WATERMARK_COLOR };
        uint32_t colorLength = std::size(color);
        constexpr int32_t offset = 0;
        Media::InitializationOptions opts;
        opts.size.width = 1;
        opts.size.height = 1;
        opts.pixelFormat = Media::PixelFormat::RGBA_8888;
        opts.alphaType = Media::AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
        int32_t stride = opts.size.width;
        pixelmap = Media::PixelMap::Create(color, colorLength, offset, stride, opts);
    }
    
    // SetNodeNum
    int32_t nodeNum = 1;
    int32_t width = VIEWPORT_WIDTH;
    int32_t height = VIEWPORT_HEIGHT;
    int32_t mode = 1;
    std::cout << "If you want to set the number of nodes, please enter 1; for the default mode, enter 2:";
    std::cin >> mode;
    std::cout << std::endl;
    if (mode > 1) {
        std::cout << "Set surfaceNode num:";
        std::cin >> nodeNum;
        std::cout << std::endl;
        std::cout << "Set surfaceNode Width:";
        std::cin >> width;
        std::cout << std::endl;
        std::cout << "Set surfaceNode Height:";
        std::cin >> height;
        std::cout << std::endl;
    }

    // Create SurfaceNode
    std::pair<vector<NodeId>, vector<RSSurfaceNode::SharedPtr>> nodeList =
        CreateRSSurfaceNodeList(nodeNum, screenId, width, height, rsUiDirector);

    if (nodeList.first.size() == 0) {
        return EXIT_FAILURE;
    }
    // Set SurfaceWatermark
    string watermarkName = "SurfaceWatermarkNameTest";
    auto res = rsUiDirector->GetRSUIContext()->GetRSRenderInterface()->SetSurfaceWatermark(getpid(), watermarkName,
        pixelmap, nodeList.first, SurfaceWatermarkType::CUSTOM_WATER_MARK);
    std::cout << "Test SetSurfaceWatermark01:" << res << std::endl;
    sleep(2);
    rsUiDirector->GetRSUIContext()->GetRSRenderInterface()->ClearSurfaceWatermarkForNodes(
        getpid(), watermarkName, nodeList.first);
    sleep(2);

    // Test the cleaning function interface 
    res = rsUiDirector->GetRSUIContext()->GetRSRenderInterface()->SetSurfaceWatermark(
        getpid(), watermarkName + "01", pixelmap, nodeList.first, SurfaceWatermarkType::CUSTOM_WATER_MARK);
    std::cout << "Test SetSurfaceWatermark02:" << res << std::endl;
    sleep(2);
    rsInterfaces.ClearSurfaceWatermark(getpid(), watermarkName + "01");
    sleep(2);

    // Test Death Listening 
    res = rsUiDirector->GetRSUIContext()->GetRSRenderInterface()->SetSurfaceWatermark(
        getpid(), watermarkName + "02", pixelmap, {},
        SurfaceWatermarkType::CUSTOM_WATER_MARK);
    std::cout << "Test SetSurfaceWatermark02:" << res << std::endl;
    sleep(3);
    return EXIT_SUCCESS;
}